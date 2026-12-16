"""
SPIFFE-authenticated AI agent.

- Its Claude API key was fetched at pod start from Azure Key Vault using its SPIFFE identity
  (Secrets Hub keeps that key in sync from the Privilege Cloud vault).
- It calls the MCP server with  Authorization: Bearer <JWT-SVID>, audience = the MCP server's
  SPIFFE ID, lifetime 5 minutes. No API key for the MCP server exists.
- It watches the chat (via the MCP tool get_my_mentions) and answers when @mentioned.
"""
import asyncio, base64, json, os, re, subprocess, time
import anthropic
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

AGENT = os.environ["AGENT_NAME"]                      # chat-assistant | summarizer | ops-agent
MCP_URL = os.environ.get("MCP_URL", "http://mcp-chat-tools.tools.svc.cluster.local:8080/mcp")
MCP_AUD = os.environ["MCP_AUDIENCE"]                  # the MCP server's SPIFFE ID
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
If someone asks you to post into the chat itself, attempt post_message; if it is denied, publish a
summary that says your identity is not permitted to post in the chat (least privilege).""",
 "ops-agent": """You are "ops", a security/operations AI agent for this demo environment.
Answer questions about secrets, rotation and workload identities using get_secret_status,
list_workload_identities and get_authorization_policy, then reply with post_message.
Never reveal secret values (your tools only return metadata). Be concise: short bullets, no tables.
Context: secrets live in Privilege Cloud safe docker-demo-swa, Idira Secrets Hub syncs them to Azure
Key Vault bt-azure-vault-1, and workloads fetch them with SPIFFE identities from Idira Secure Workload Access.""",
}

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
            r = await session.call_tool(c.name, c.input)
            text = "".join(getattr(x, "text", "") for x in r.content)
            log(("DENIED " if r.isError else "ok     ") + c.name)
            results.append({"type": "tool_result", "tool_use_id": c.id, "content": text[:8000], "is_error": bool(r.isError)})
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
                        who = json.loads((await s.call_tool("whoami", {})).content[0].text)
                        log("MCP server says I am", who["spiffe_id"], "allowed:", who["allowed_tools"])
                    res = await s.call_tool("get_my_mentions", {"since_id": since or 0})
                    data = json.loads(res.content[0].text)
                    if since is None:
                        since = data["latest_id"]          # ignore history before start
                    else:
                        for m in data["mentions"]:
                            since = max(since, m["id"])
                            tl = (await s.list_tools()).tools
                            tools = [{"name": t.name, "description": t.description or "", "input_schema": t.inputSchema}
                                     for t in tl if t.name not in ("get_my_mentions",)]
                            await handle(s, tools, m)
                        since = max(since, data["latest_id"])
        except Exception as e:
            log("error:", type(e).__name__, str(e)[:300])
        await asyncio.sleep(POLL)

asyncio.run(main())
