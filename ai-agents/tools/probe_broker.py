"""Probe which JWT-SVID audience the Idira Identity Broker accepts. Run inside an agent pod:
   kubectl -n agents exec -i deploy/chat-assistant -c agent -- python - < ai-agents/tools/probe_broker.py
Prints HTTP status and the broker's error text; never prints tokens."""
import base64, json, os, re, subprocess, urllib.request, urllib.error
URL = os.environ.get("PROBE_URL", "https://bt-test.data.aigw.cyberark.cloud/mcp/chat-tools")
AUDS = os.environ.get("PROBE_AUDS", "").split(",") if os.environ.get("PROBE_AUDS") else [
    URL, "https://bt-test.data.aigw.cyberark.cloud", "https://bt-test.data.aigw.cyberark.cloud/",
    "https://bt-test.cyberark.cloud", "bt-test", "aigw", "conjur"]
def svid(aud):
    out = subprocess.run(["swa-agent", "api", "fetch", "jwt", "--audience", aud, "--output", "json",
                          "--socketPath", "/run/swa/api.sock"], capture_output=True, text=True, timeout=15).stdout
    return re.search(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", out).group(0)
body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
        "capabilities": {}, "clientInfo": {"name": "probe", "version": "1"}}}).encode()
for aud in AUDS:
    tok = svid(aud)
    p = tok.split(".")[1]; c = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    req = urllib.request.Request(URL, data=body, headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json",
                                                         "Accept": "application/json, text/event-stream"})
    try:
        r = urllib.request.urlopen(req, timeout=20); code, text = r.status, r.read()[:300].decode(errors="replace")
    except urllib.error.HTTPError as e:
        code, text = e.code, e.read()[:300].decode(errors="replace")
    except Exception as e:
        code, text = "ERR", repr(e)[:200]
    print(f"aud={aud!r:62} sub={c['sub'].split('/ns/')[-1]} -> {code} {text.strip()}")
