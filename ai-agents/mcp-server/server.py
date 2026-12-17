"""
MCP server "chat-tools". Two modes (env AUTH_MODE):

  idira-broker (default)  Agents call the Idira Identity Broker with their SPIFFE JWT-SVID. The broker
                          authenticates the agent, enforces the Idira access policy (which tools), audits,
                          and forwards allowed calls here with the broker API key. This server accepts ONLY
                          requests carrying that key, which it fetched from the Privilege Cloud vault with its
                          own SPIFFE identity at pod start. Direct calls that bypass the broker are rejected.

  spiffe-direct           Agents call this server directly with a JWT-SVID (audience = this server's SPIFFE
                          ID), validated by the local SWA agent and authorized by the POLICY table below.
"""
import asyncio, base64, contextvars, hashlib, hmac, json, os, re, time, urllib.parse, urllib.request
from datetime import datetime, timezone

import psycopg
import redis
import uvicorn
from mcp.server.fastmcp import FastMCP, Context

TD = "spiffe://bt-demo.lab/k8s-quick-setup-ng"
MY_ID = os.environ.get("MY_SPIFFE_ID", f"{TD}/ns/tools/sa/mcp-chat-tools")
SOCKET = os.environ.get("SWA_SOCKET", "/run/swa/api.sock")
AUTH_MODE = os.environ.get("AUTH_MODE", "idira-broker")
BROKER_HEADER = os.environ.get("BROKER_KEY_HEADER", "x-api-key").lower()
BROKER_KEY = open("/secrets/MCP_BROKER_API_KEY").read().strip() if AUTH_MODE == "idira-broker" else None
AGENT_HANDLES = {"chat-assistant": "assistant", "summarizer": "summarize", "ops-agent": "ops"}

# ---------------- Authorization policy: SPIFFE ID -> allowed tools ----------------
BASE = ["get_my_mentions", "whoami"]
POLICY = {
    f"{TD}/ns/agents/sa/chat-assistant": BASE + ["read_recent_messages", "post_message"],
    f"{TD}/ns/agents/sa/summarizer":     BASE + ["read_recent_messages", "post_summary"],
    f"{TD}/ns/agents/sa/ops-agent":      BASE + ["get_secret_status", "list_workload_identities",
                                                 "get_authorization_policy", "post_message"],
}

# ---------------- Backends (passwords come from /secrets, fetched via SPIFFE at pod start) ----------------
def _read(p): return open(p).read().strip()
PG_ARGS = dict(host="postgres.apps.svc.cluster.local", dbname="chatapp", user="chatuser", password=_read("/secrets/POSTGRES_PASSWORD"))
R = redis.Redis(host="redis.apps.svc.cluster.local", port=6379, password=_read("/secrets/REDIS_PASSWORD"), decode_responses=True)

def now(): return datetime.now(timezone.utc).isoformat()
def short(spiffe_id): 
    m = re.search(r"/ns/([^/]+)/sa/([^/]+)$", spiffe_id or "")
    return f"{m.group(1)}/{m.group(2)}" if m else (spiffe_id or "unknown")

def audit(caller, tool, allowed, reason, token=None):
    ev = {"ts": now(), "caller": caller, "caller_short": short(caller), "tool": tool,
          "decision": "allowed" if allowed else "denied", "reason": reason,
          "token": token or {}, "server": MY_ID}
    try:
        R.publish("mcp-audit", json.dumps(ev))
        R.lpush("mcp-audit-log", json.dumps(ev)); R.ltrim("mcp-audit-log", 0, 99)
    except Exception as e:
        print("audit publish failed:", e, flush=True)
    print(("ALLOW" if allowed else "DENY "), short(caller), tool, "-", reason, flush=True)

# ---------------- SPIFFE JWT-SVID validation via the local SWA agent ----------------
CALLER = contextvars.ContextVar("caller", default=None)
_cache = {}  # token sha256 -> (claims, exp)

def _claims(tok):
    p = tok.split(".")[1]; return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))

async def validate(tok):
    if not tok or tok.count(".") != 2:
        return None, "missing or malformed bearer token"
    key = hashlib.sha256(tok.encode()).hexdigest()
    hit = _cache.get(key)
    if hit and hit[1] > time.time():
        return hit[0], "ok (cached)"
    proc = await asyncio.create_subprocess_exec(
        "swa-agent", "api", "validate", "jwt", "--audience", MY_ID, "--svid", tok, "--socketPath", SOCKET,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    out, err = await proc.communicate()
    if proc.returncode != 0:
        return None, "SWA validation failed: " + (err or out).decode().strip()[:200]
    c = _claims(tok)
    _cache[key] = (c, c.get("exp", 0))
    return c, "signature, issuer, audience and expiry verified by SWA agent"

async def _reject(send, why):
    body = json.dumps({"error": "unauthorized", "detail": why}).encode()
    await send({"type": "http.response.start", "status": 401,
                "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
    await send({"type": "http.response.body", "body": body})

_seen_header_names = False

class SpiffeAuth:
    """ASGI middleware. idira-broker: only requests carrying the broker API key get through.
    spiffe-direct: only requests with a valid JWT-SVID for this server get through."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        global _seen_header_names
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            return await self.app(scope, receive, send)
        hdrs = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        if AUTH_MODE == "idira-broker":
            presented = hdrs.get(BROKER_HEADER, "").strip()
            auth = hdrs.get("authorization", "").strip()
            if not presented and auth.lower().startswith("bearer "):
                presented = auth[7:].strip()
            elif not presented and auth:
                presented = auth
            if not (presented and hmac.compare_digest(presented, BROKER_KEY)):
                fp = lambda v: hashlib.sha256(v.encode()).hexdigest()[:8] if v else "-"
                # diagnostics without values: header names, length and short fingerprint of what was presented
                print(f"  rejected request: headers={sorted(hdrs)} auth_scheme={auth.split(' ')[0] if auth else '-'} "
                      f"presented_len={len(presented)} presented_fp={fp(presented)} expected_len={len(BROKER_KEY)} expected_fp={fp(BROKER_KEY)}",
                      flush=True)
                audit("not-via-broker", "(connect)", False,
                      "rejected: request did not come through the Idira Identity Broker (no valid broker key)")
                return await _reject(send, "requests must come through the Idira Identity Broker")
            if not _seen_header_names:   # names only, never values: shows what context Idira forwards
                print("broker request header names:", sorted(hdrs), flush=True); _seen_header_names = True
            return await self.app(scope, receive, send)
        auth = hdrs.get("authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        claims, why = await validate(tok)
        if not claims:
            caller = "unauthenticated"
            try: caller = _claims(tok).get("sub", caller)
            except Exception: pass
            audit(caller, "(connect)", False, why)
            body = json.dumps({"error": "unauthorized", "detail": why}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
            return await send({"type": "http.response.body", "body": body})
        CALLER.set(claims)
        scope.setdefault("state", {})["caller"] = claims
        return await self.app(scope, receive, send)

QUIET_TOOLS = {"get_my_mentions", "whoami"}

def authorize(tool, ctx: Context, agent: str = ""):
    if AUTH_MODE == "idira-broker":
        who = agent or "agent"
        if tool not in QUIET_TOOLS:
            audit(f"idira-broker/{who}", tool, True,
                  f"allowed by Idira access policy for {who} (enforced at the Identity Broker)",
                  {"enforced_by": "Idira Identity Broker", "agent_auth": "SPIFFE JWT-SVID"})
        return who
    claims = CALLER.get()
    if claims is None:  # fallback: read from the request state
        req = getattr(getattr(ctx, "request_context", None), "request", None)
        claims = getattr(getattr(req, "state", None), "caller", None) if req else None
    caller = (claims or {}).get("sub", "unknown")
    tok = {k: claims.get(k) for k in ("iss", "aud", "iat", "exp")} if claims else {}
    allowed = tool in POLICY.get(caller, [])
    reason = (f"policy allows {tool} for {short(caller)}" if allowed
              else f"{short(caller)} is not permitted to call {tool}" if caller in POLICY
              else f"{short(caller)} has a valid SPIFFE identity but is not an authorized agent")
    # Background polling (allowed get_my_mentions / whoami) would flood the demo log; denials are always logged.
    if not (allowed and tool in QUIET_TOOLS):
        audit(caller, tool, allowed, reason, tok)
    if not allowed:
        raise PermissionError(f"DENIED by MCP server policy: {reason}")
    return caller

# ---------------- Tools ----------------
mcp = FastMCP("chat-tools", stateless_http=True, json_response=True, host="0.0.0.0")

def _pg(): return psycopg.connect(**PG_ARGS, connect_timeout=5)
def _agent_name(caller): return short(caller).split("/")[-1]
AGENT_PARAM_DOC = " (agent: filled in automatically by the agent runtime)"

@mcp.tool()
async def whoami(agent: str = "", ctx: Context = None) -> str:
    """Return the caller's identity and who enforces its tool access.""" 
    caller = authorize("whoami", ctx, agent)
    if AUTH_MODE == "idira-broker":
        return json.dumps({"agent": caller, "auth_mode": AUTH_MODE,
                           "authorization": "Idira Secure AI agents access policy, enforced at the Identity Broker"})
    return json.dumps({"spiffe_id": caller, "auth_mode": AUTH_MODE, "allowed_tools": POLICY.get(caller, [])})

@mcp.tool()
async def get_my_mentions(since_id: int = 0, agent: str = "", ctx: Context = None) -> str:
    """Chat messages that mention @<your agent name> with id > since_id."""
    caller = authorize("get_my_mentions", ctx, agent)
    who = agent if AUTH_MODE == "idira-broker" else _agent_name(caller)
    name = AGENT_HANDLES.get(who, who)
    with _pg() as c:
        rows = c.execute("SELECT id, username, message, created_at FROM messages WHERE id > %s AND message ILIKE %s "
                         "AND username NOT LIKE '🤖%%' ORDER BY id LIMIT 10", (since_id, f"%@{name}%")).fetchall()
        last = c.execute("SELECT COALESCE(MAX(id),0) FROM messages").fetchone()[0]
    return json.dumps({"mentions": [{"id": r[0], "from": r[1], "text": r[2], "at": r[3].isoformat()} for r in rows],
                       "latest_id": last})

@mcp.tool()
async def read_recent_messages(limit: int = 20, agent: str = "", ctx: Context = None) -> str:
    """Read the most recent chat messages (max 50)."""
    authorize("read_recent_messages", ctx, agent)
    with _pg() as c:
        rows = c.execute("SELECT username, message, created_at FROM messages ORDER BY id DESC LIMIT %s", (min(limit, 50),)).fetchall()
    return json.dumps([{"from": r[0], "text": r[1], "at": r[2].isoformat()} for r in reversed(rows)])

@mcp.tool()
async def post_message(text: str, agent: str = "", ctx: Context = None) -> str:
    """Post a message into the chat as yourself."""
    caller = authorize("post_message", ctx, agent)
    user = "🤖 " + ((agent or "agent") if AUTH_MODE == "idira-broker" else _agent_name(caller))
    with _pg() as c:
        c.execute("INSERT INTO messages (username, message) VALUES (%s, %s)", (user, text[:2000]))
    R.publish("chat", json.dumps({"username": user, "message": text[:2000]}))
    return "posted"

@mcp.tool()
async def post_summary(text: str, agent: str = "", ctx: Context = None) -> str:
    """Publish a summary to the Summaries board (not the chat)."""
    caller = authorize("post_summary", ctx, agent)
    ev = {"ts": now(), "by": (agent or "agent") if AUTH_MODE == "idira-broker" else _agent_name(caller), "text": text[:4000]}
    R.publish("summary", json.dumps(ev)); R.lpush("summaries", json.dumps(ev)); R.ltrim("summaries", 0, 19)
    return "summary published"

VARS = {"postgres": "data/vault/docker-demo-swa/docker-demo-postgres-password/password",
        "redis": "data/vault/docker-demo-swa/docker-demo-redis-password/password"}

def _svid(aud):
    import subprocess
    out = subprocess.run(["swa-agent", "api", "fetch", "jwt", "--audience", aud, "--output", "json",
                          "--socketPath", SOCKET], capture_output=True, text=True, timeout=15).stdout
    return re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", out).group(0)

def _sm_status():
    """MCP server's OWN identity: SPIFFE -> Idira Secrets Manager (version + fingerprint, never values)."""
    base, acct = os.environ["SM_URL"], os.environ["SM_ACCOUNT"]
    req = urllib.request.Request(f"{base}/{os.environ['SM_AUTHN']}/{acct}/authenticate",
                                 data=urllib.parse.urlencode({"jwt": _svid("conjur")}).encode(),
                                 headers={"Accept-Encoding": "base64"})
    tok = urllib.request.urlopen(req, timeout=20).read().decode()
    h = {"Authorization": f'Token token="{tok}"'}
    res = {}
    for k, var in VARS.items():
        q = urllib.parse.quote(var, safe="")
        meta = json.load(urllib.request.urlopen(urllib.request.Request(f"{base}/resources/{acct}/variable/{q}", headers=h), timeout=20))
        val = urllib.request.urlopen(urllib.request.Request(f"{base}/secrets/{acct}/variable/{q}", headers=h), timeout=20).read().decode()
        res[k] = {"vault_account": var.split("/")[-2], "secrets_manager_version": max([x.get("version", 0) for x in meta.get("secrets", [])] or [0]),
                  "fingerprint": "sha256:" + hashlib.sha256(val.encode()).hexdigest()[:12],
                  "source": "Privilege Cloud safe docker-demo-swa (via Idira Secrets Manager)"}
    return res

def _akv_status():
    """Optional: Azure Key Vault copy (Secrets Hub). Needs a federated credential for this SPIFFE ID."""
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": os.environ["AZURE_CLIENT_ID"],
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": _svid("api://AzureADTokenExchange"), "scope": "https://vault.azure.net/.default"}).encode()
    tok = json.load(urllib.request.urlopen(f"https://login.microsoftonline.com/{os.environ['AZURE_TENANT_ID']}/oauth2/v2.0/token", body, timeout=20))["access_token"]
    res = {}
    for k, name in {"postgres": "docker-demo-swa-docker-demo-postgres-password", "redis": "docker-demo-swa-docker-demo-redis-password"}.items():
        d = json.load(urllib.request.urlopen(urllib.request.Request(f"{os.environ['AKV_URL']}/secrets/{name}?api-version=7.4",
                                                                    headers={"Authorization": f"Bearer {tok}"}), timeout=20))
        res[k] = {"akv_secret": name, "akv_version": d["id"].split("/")[-1][:12],
                  "akv_last_updated": datetime.fromtimestamp(d["attributes"]["updated"], timezone.utc).isoformat(),
                  "fingerprint": "sha256:" + hashlib.sha256(d["value"].encode()).hexdigest()[:12]}
    return res

def _status():
    out = {"secrets_manager": _sm_status()}
    try:
        akv = _akv_status(); out["azure_key_vault"] = akv
        out["in_sync"] = {k: akv[k]["fingerprint"] == out["secrets_manager"][k]["fingerprint"] for k in akv}
    except Exception as e:
        out["azure_key_vault"] = f"not checked ({type(e).__name__}) - optional federated credential not configured"
    return out

@mcp.tool()
async def get_secret_status(agent: str = "", ctx: Context = None) -> str:
    """Rotation status of the chat app's secrets: vault version + fingerprint from Secrets Manager (and Azure Key Vault copy if configured). Never values."""
    authorize("get_secret_status", ctx, agent)
    return json.dumps(await asyncio.to_thread(_status))

@mcp.tool()
async def list_workload_identities(agent: str = "", ctx: Context = None) -> str:
    """Workloads running in the demo namespaces and the SPIFFE ID each one gets."""
    authorize("list_workload_identities", ctx, agent)
    tok = open("/var/run/secrets/kubernetes.io/serviceaccount/token").read()
    import ssl
    sctx = ssl.create_default_context(cafile="/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    out = []
    for ns in ["apps", "agents", "tools", "default"]:
        req = urllib.request.Request(f"https://kubernetes.default.svc/api/v1/namespaces/{ns}/pods",
                                     headers={"Authorization": f"Bearer {tok}"})
        for p in json.load(urllib.request.urlopen(req, context=sctx, timeout=10))["items"]:
            sa = p["spec"].get("serviceAccountName", "default")
            out.append({"pod": p["metadata"]["name"], "namespace": ns, "phase": p["status"].get("phase"),
                        "spiffe_id": f"{TD}/ns/{ns}/sa/{sa}"})
    return json.dumps(out)

@mcp.tool()
async def get_authorization_policy(agent: str = "", ctx: Context = None) -> str:
    """Where agent-to-tool authorization is managed, and (in direct mode) the local policy."""
    authorize("get_authorization_policy", ctx, agent)
    if AUTH_MODE == "idira-broker":
        return json.dumps({"managed_in": "Idira > Manage > Policies: Secure AI agents access policies",
                           "enforced_at": "Idira Identity Broker (every call: SPIFFE JWT-SVID authn, policy check, audit)",
                           "mcp_server_accepts": "only calls forwarded by the broker (broker API key from the vault)",
                           "audit": "Idira Audit service, plus this server's log of calls that passed the broker"})
    return json.dumps({short(k): v for k, v in POLICY.items()})

# ---------------- App ----------------
app = SpiffeAuth(mcp.streamable_http_app())

if __name__ == "__main__":
    print("MCP server chat-tools — my SPIFFE ID:", MY_ID, "| auth mode:", AUTH_MODE,
          (f"| broker key header: {BROKER_HEADER} (key {len(BROKER_KEY)} chars)" if BROKER_KEY else ""), flush=True)
    uvicorn.run(app, host="0.0.0.0", port=8080, log_level="warning")
