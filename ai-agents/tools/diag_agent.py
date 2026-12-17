"""One agent cycle against the broker with full error detail. Run inside an agent pod:
   kubectl -n agents exec -i deploy/chat-assistant -c agent -- python - < ai-agents/tools/diag_agent.py
Never prints tokens."""
import asyncio, os, re, subprocess, traceback
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
URL, AUD, AGENT = os.environ["MCP_URL"], os.environ["MCP_AUDIENCE"], os.environ["AGENT_NAME"]
out = subprocess.run(["swa-agent","api","fetch","jwt","--audience",AUD,"--output","json","--socketPath","/run/swa/api.sock"],
                     capture_output=True, text=True, timeout=15)
m = re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", out.stdout); print("SVID:", "ok" if m else "MISSING " + (out.stderr or out.stdout)[:200])
def leaves(e):
    if isinstance(e, BaseExceptionGroup):
        for x in e.exceptions: yield from leaves(x)
    else: yield e
async def main():
    async with streamablehttp_client(URL, headers={"Authorization": "Bearer " + m.group(0)}) as (r, w, _):
        async with ClientSession(r, w) as s:
            print("initialize:", (await s.initialize()).serverInfo.name)
            tl = (await s.list_tools()).tools; print("tools:", [t.name for t in tl])
            names = {t.name.split("__")[0]: t.name for t in tl}
            for base, args in [("whoami", {"agent": AGENT}), ("get_my_mentions", {"since_id": 0, "agent": AGENT})]:
                if base not in names: print(base, ": not visible"); continue
                res = await s.call_tool(names[base], args)
                print(base, "->", "ERROR" if res.isError else "ok", "".join(getattr(x, "text", "") for x in res.content)[:300])
try:
    asyncio.run(main())
except BaseException as e:
    for x in leaves(e):
        print("FAILED:", type(x).__name__, str(x)[:500])
        traceback.print_exception(x, limit=3)
