"""
SPIFFE-authenticated AI agent.

- Its Claude API key was fetched at pod start from the Privilege Cloud vault (via Idira Secrets Manager)
  using its SPIFFE identity.
- It calls MCP tools with  Authorization: Bearer <JWT-SVID>  (5-minute lifetime). MCP_URL is either the
  Idira Identity Broker gateway URL (Idira authenticates the SPIFFE ID, enforces the access policy and
  audits every call) or, in direct mode, the MCP server itself.
- It watches the chat (via the MCP tool get_my_mentions) and answers when @mentioned.
"""
import asyncio, base64, json, os, re, subprocess, time
import anthropic
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

AGENT = os.environ["AGENT_NAME"]                      # chat-assistant | summarizer | ops-agent
MCP_URL = os.environ.get("MCP_URL", "http://mcp-chat-tools.tools.svc.cluster.local:8080/mcp")
MCP_AUD = os.environ["MCP_AUDIENCE"]                  # audience the receiver expects for the JWT-SVID
SOCKET = os.environ.get("SWA_SOCKET", "/run/swa/api.sock")
MODEL = os.environ.get("MODEL", "claude-sonnet-5")
POLL = float(os.environ.get("POLL_SECONDS", "4"))

PROMPTS = {
 "chat-assistant": """You are "assistant", an AI agent in a team chat app used to demo workload identity.
When mentioned, use read_recent_messages if context helps, then answer by calling post_message.
Keep replies short (1-3 sentences), friendly and accurate. You authenticate to your tools with your
SPIFFE identity (no API keys); if asked how you're authenticated, say so.""",
 "summarizer": """You are "summarizer", an AI agent that summarizes the team chat.
When mentioned, call read_recent_messages and publish a concise bullet summary with post_summary.
If someone asks you to post into the chat itself, attempt post_message; if it is denied or not
available to you, publish a summary that says your identity is not permitted to post in the chat
(least privilege, enforced by Idira).""",
 "ops-agent": """You are "ops", a security/operations AI agent for this demo environment.
Answer questions about secrets, rotation and workload identities using get_secret_status,
list_workload_identities and get_authorization_policy, then reply with post_message.
Never reveal secret values (your tools only return metadata). Be concise, no tables, no markdown headers.

For secret sync / rotation questions, call get_secret_status and reply in this shape (one line per secret):
"Secret sync check (vault -> Secrets Hub -> Azure Key Vault):
- postgres: vault v<version> sha256:<fp> | AKV sha256:<fp>, updated <time> -> IN SYNC / OUT OF SYNC
- redis: ...
How I checked: my SPIFFE ID read the vault copy from Idira Secrets Manager and, separately, federated into
Entra ID (no client secret) to read the Azure Key Vault copy. Only fingerprints are compared; values never leave."
If a secret is OUT OF SYNC, say Secrets Hub has probably not synced the latest rotation yet (it syncs on a
schedule) and suggest asking again in a minute. If Azure could not be checked, say why in one line.
Agent-to-tool access is governed by Idira Secure AI agents policies enforced at the Identity Broker.
Context: secrets live in Privilege Cloud safe docker-demo-swa, Idira Secrets Hub syncs them to Azure
Key Vault bt-azure-vault-1, and workloads fetch them with SPIFFE identities from Idira Secure Workload Access.""",
}

AGENT_ARG_TOOLS = set()   # tools that take an 'agent' parameter (hidden from the model)
REAL = {}                 # base tool name -> name as exposed (the Idira broker exposes "<tool>__<server>")

def base(name): return name.split("__")[0]

def learn_names(tl):
    for t in tl:
        REAL[base(t.name)] = t.name

def tool_specs(tl):
    learn_names(tl)
    specs = []
    for t in tl:
        if base(t.name) in ("get_my_mentions", "whoami"):
            continue
        schema = json.loads(json.dumps(t.inputSchema or {"type": "object", "properties": {}}))
        if "agent" in schema.get("properties", {}):
            AGENT_ARG_TOOLS.add(base(t.name))
            schema["properties"].pop("agent")
            if "agent" in schema.get("required", []): schema["required"].remove("agent")
        specs.append({"name": base(t.name), "description": (t.description or "").replace("Proxied version of ", ""), "input_schema": schema})
    return specs

def _leaves(e):
    if isinstance(e, BaseExceptionGroup):
        for x in e.exceptions: yield from _leaves(x)
    else:
        yield e

def log(*a): print(f"[{AGENT}]", *a, flush=True)
def claims(t): p = t.split(".")[1]; return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))

_tok, _exp = None, 0
def svid():
    """JWT-SVID for the MCP server, from the node's SWA agent. Refreshed before it expires."""
    global _tok, _exp
    if _tok and _exp - time.time() > 60:
        return _tok
    out = subprocess.run(["swa-agent", "api", "fetch", "jwt", "--audience", MCP_AUD, "--output", "json",
                          "--socketPath", SOCKET], capture_output=True, text=True, timeout=15)
    m = re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", out.stdout)
    if not m:
        raise RuntimeError("SWA agent returned no JWT-SVID: " + (out.stderr or out.stdout)[:200])
    _tok = m.group(0); c = claims(_tok); _exp = c["exp"]
    log(f"new JWT-SVID  sub={c['sub']}  aud={c['aud']}  expires_in={int(_exp - time.time())}s")
    return _tok

llm = anthropic.Anthropic(api_key=open("/secrets/ANTHROPIC_API_KEY").read().strip())

async def handle(session, tools, mention):
    log(f"mentioned by {mention['from']}: {mention['text'][:120]}")
    msgs = [{"role": "user", "content": f"Chat message from {mention['from']}: {mention['text']}"}]
    for _ in range(6):
        resp = await asyncio.to_thread(llm.messages.create, model=MODEL, max_tokens=1024,
                                       system=PROMPTS[AGENT], tools=tools, messages=msgs)
        msgs.append({"role": "assistant", "content": resp.content})
        calls = [b for b in resp.content if b.type == "tool_use"]
        if not calls:
            return
        results = []
        for c in calls:
            args = dict(c.input)
            if c.name in AGENT_ARG_TOOLS:
                args["agent"] = AGENT          # identity label filled in by the runtime, not the model
            try:
                r = await session.call_tool(REAL.get(c.name, c.name), args)
                text = "".join(getattr(x, "text", "") for x in r.content); err = bool(r.isError)
            except Exception as e:             # e.g. the Identity Broker refusing the call
                text, err = f"DENIED/failed: {type(e).__name__}: {e}"[:2000], True
            log(("DENIED " if err else "ok     ") + c.name + ("  " + text[:200] if err else ""))
            results.append({"type": "tool_result", "tool_use_id": c.id, "content": text[:8000], "is_error": err})
        msgs.append({"role": "user", "content": results})

async def main():
    log(f"starting; MCP server {MCP_URL} (audience {MCP_AUD}); model {MODEL}")
    since = None
    while True:
        try:
            async with streamablehttp_client(MCP_URL, headers={"Authorization": "Bearer " + svid()}) as (r, w, _):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    if since is None:
                        tl = (await s.list_tools()).tools
                        learn_names(tl)
                        log("tools visible to me:", [t.name for t in tl])
                        if "whoami" in REAL:
                            r0 = await s.call_tool(REAL["whoami"], {"agent": AGENT})
                            log("whoami:", "".join(getattr(x, "text", "") for x in r0.content)[:300])
                    if not REAL:
                        learn_names((await s.list_tools()).tools)
                    res = await s.call_tool(REAL.get("get_my_mentions", "get_my_mentions"), {"since_id": since or 0, "agent": AGENT})
                    if res.isError:
                        raise RuntimeError("get_my_mentions refused: " + "".join(getattr(x, "text", "") for x in res.content)[:300])
                    data = json.loads(res.content[0].text)
                    if since is None:
                        since = data["latest_id"]          # ignore history before start
                    else:
                        for m in data["mentions"]:
                            since = max(since, m["id"])
                            tools = tool_specs((await s.list_tools()).tools)
                            await handle(s, tools, m)
                        since = max(since, data["latest_id"])
        except BaseException as e:
            if isinstance(e, (KeyboardInterrupt, SystemExit)): raise
            for x in _leaves(e):                     # unwrap anyio ExceptionGroups so the real cause is logged
                log("error:", type(x).__name__, str(x)[:300])
        await asyncio.sleep(POLL)

asyncio.run(main())
