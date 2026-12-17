# Runbook — Zero Stored Secrets (SWA + Secrets Hub + Azure Key Vault)

Built 2026-12-16 on Skytap VM `ubn2510` (10.0.0.5), k3s v1.35.11, tenant `bt-test`.

## 1. Components (what exists and why)

| Layer | Item | Purpose |
|---|---|---|
| Privilege Cloud | Safe `docker-demo-swa` | Source of truth for the two passwords |
| | Accounts `docker-demo-postgres-password`, `docker-demo-redis-password` | Platform `Generic-App-Secret`, automatic management off |
| | Platform `Generic-App-Secret` | Copy of Business Website; Allowed safes = `docker-demo-swa` |
| | Safe members | `SecretsHub` (List, Use, Retrieve, View Safe members, **Access Safe without confirmation**); `Conjur Sync` |
| Secrets Hub | Policy `docker_demo_swa to BT_Azure_Vault_1` | Safe → AKV, "sync only the password as plain text" ON |
| Azure | Key Vault `BT-Azure-Vault-1` (RBAC) | Holds `docker-demo-swa-docker-demo-postgres-password`, `...-redis-password` |
| | App registration `docker-demo-swa-akv` (client `a42e728b-068d-4bb0-a837-df4c481d43d6`) | **No secret/cert.** Federated credential: issuer = SWA trust domain, subject = app SPIFFE ID, audience `api://AzureADTokenExchange`. Role **Key Vault Secrets User** on the vault |
| Idira SWA | Trust domain `bt-demo.lab`, server group `k8s-quick-setup-sg`, node group `k8s-quick-setup-ng`, cluster `k8s-quick-setup-cluster` | Issues SPIFFE IDs |
| k3s | `swa-system`: `swa-server` (Deployment), `swa-agent` (DaemonSet) | Images imported locally: `swa-server:1.2.3-amd64`, `swa-agent:1.2.3-amd64` |
| | Node: `/usr/local/bin/swa-agent` | CLI used by the init containers (hostPath) |
| | `apps`: SA `docker-demo-sa`, postgres, redis, docker-demo | App |
| Secrets Manager (optional 2nd path) | `authn-jwt/secureWorkloadAccess`, host `data/swa/trust-domains/bt-demo.lab/workloads/<spiffe-id>`, grant to `data/vault/docker-demo-swa/delegation/consumers` | Same SPIFFE ID can read `data/vault/docker-demo-swa/*/password` directly |

Issuer URL: `https://bt-test.secretsmgr.cyberark.cloud/api/swa/trust-domains/bt-demo.lab` (publishes `/.well-known/openid-configuration` and `/jwks`).

## 2. Install SWA on k3s (from `Secure Workload Access-1.2.3.zip`)
```bash
cd ~/swa && mkdir -p release && tar -xzf swa-release-1.2.3.tgz -C release && cd release
k3s ctr images import container-images/swa-server-1.2.3-amd64.tar
k3s ctr images import container-images/swa-agent-1.2.3-amd64.tar
(cd helm && tar -xzf swa-server-0.1.0.tgz && tar -xzf swa-agent-0.1.0.tgz)
install -m 0755 binaries/swa-agent_1.2.3_linux_amd64/swa-agent /usr/local/bin/swa-agent
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
AUTHN='<authnID from the server's Authentication tab in Idira — copy, don't retype>'
helm install swa-server ./helm/swa-server/ -n swa-system --create-namespace \
  --set image.repository=swa-server --set image.tag=1.2.3-amd64 \
  --set controlPlane.url=https://bt-test-secretsmanager.cyberark.cloud \
  --set controlPlane.auth.type=jwt --set controlPlane.auth.authnID="$AUTHN" \
  --set controlPlane.auth.audience=conjur --set serviceAccount.name=swa-server
helm install swa-agent ./helm/swa-agent/ -n swa-system \
  --set image.repository=swa-agent --set image.tag=1.2.3-amd64 \
  --set trustDomain.name=bt-demo.lab \
  --set server.address=swa-server.swa-system.svc.cluster.local:8443 \
  --set nodeAttestor.type=k8s_psat \
  --set bootstrap.bundleSourceUrl=https://bt-test-secretsmanager.cyberark.cloud/api/swa/trust-domains/bt-demo.lab/.well-known/ca-bundles \
  --set nodeAttestor.k8s_psat.cluster=k8s-quick-setup-cluster \
  --set nodeAttestor.k8s_psat.audience=swa-server \
  --set podLabels.swa_nodegroup=k8s-quick-setup-ng
```
Healthy server log: `Received intermediate certificate from control plane`, `KeyUploaded`. Healthy agent: server log shows `SVIDIssued ... subject=spiffe://bt-demo.lab/swa-agent/...`.

## 3. Deploy the app
```bash
git clone https://github.com/bill-till/docker-demo.git && cd docker-demo
kubectl apply -f swa-setup.yaml
kubectl apply -f postgres-deployment.yaml -f redis-deployment.yaml -f chat-deployment.yaml
kubectl -n apps get pods
kubectl -n apps logs deploy/docker-demo -c fetch-secrets
kubectl -n apps get secrets        # expect: No resources found
```
App: `http://10.0.0.5:32231`

## 4. Demo script (~12 min)
1. **Before** — Secrets Hub → Secrets: anything "sourced outside PAM" is unmanaged sprawl.
2. **Source of truth** — Privilege Cloud safe `docker-demo-swa`, two accounts (Generic-App-Secret platform).
3. **Sync** — Secrets Hub policy → AKV secrets tagged *Sourced by CyberArk*.
4. **Nothing stored** — `kubectl -n apps get secrets` (empty); Entra app `docker-demo-swa-akv` shows 0 secrets / 0 certificates.
5. **App** (`http://10.0.0.5:32231`) — click **Fetch live from Azure Key Vault (via SPIFFE)**:
   evidence cards show the SPIFFE ID + expiry, *client secret used: no*, Key Vault version/updated time.
   **Reveal values** shows the real passwords (demo switch `DEMO_SHOW_SECRETS=true` in `chat-deployment.yaml`).
6. **Rotation, live**:
   - Privilege Cloud → account `docker-demo-redis-password` → **Change** (or change only in the vault) → new value.
   - Tick **auto every 15s** in the app. Within Secrets Hub's sync interval the Redis card flips to
     **⚠ changed in Key Vault**: new Key Vault version, new updated time, new fingerprint/value — pulled live with the SPIFFE identity.
   - `kubectl -n apps rollout restart deploy redis docker-demo` → card returns to **✔ pod and Key Vault match**; chat still works.
   - (Postgres: after rotating, also `ALTER USER chatuser PASSWORD '<new>'`, or use a PostgreSQL platform so CPM does it.)
7. **Close** — humans (SIA), pipelines (OIDC) and workloads (SPIFFE) all authenticate by identity; zero stored secrets.

## 5. Gotchas found during the build
| Symptom | Cause / fix |
|---|---|
| swa-server CrashLoop: `Auth.Type failed on 'oneof'`, `AuthnID required` | Wizard emits `controlPlane.auth.type="JWT"`; chart 0.1.0 needs lowercase `jwt` |
| k3s 1.37 not supported | SWA supports 1.33–1.35; reinstall with `INSTALL_K3S_CHANNEL=v1.35` |
| Add Account: "no safes to show" | Platform **Allowed safes** regex (`BZ_I_*` on Business Website) — use the `Generic-App-Secret` copy |
| Secrets Hub policy: "missing permissions … accessWithoutConfirmation" | Add **Access Safe without confirmation** to SecretsHub on the safe |
| Secrets Manager 422 "Illegal absolute id" granting consumers | Load the grant in branch `data/vault/<safe>/delegation` with `role: !group consumers` |
| `conjur init -t` unknown flag | CLI 9.4: `conjur init saas -u https://bt-test.secretsmgr.cyberark.cloud/api` |
| Entra ID officially supports RS256 only | SWA signs RS512; worked in this lab (ask product team about RS256) |
| Secrets Hub AKV names | `<safe>-<account>` → `docker-demo-swa-docker-demo-postgres-password` |
| Chat silently not sending after rotating Postgres | DB still has the old password → `ALTER USER chatuser …` (app now retries forever and shows the error in the chat header) |
| Chat messages duplicated | Two replicas + socket.io long-polling without sticky sessions → app now uses WebSocket-only |
| Old safe can't be deleted | Safe retention; empty safe deletable after the retention period |

## 6. Rotation notes
- Redis and the app pick up a new password on pod restart (`kubectl -n apps rollout restart deploy`).
- Postgres stores the password in its data directory at first init. After rotating, also run
  `ALTER USER chatuser PASSWORD '<new>'` (or switch the account to a PostgreSQL platform so CPM does it).

## 7. Teardown / reset
```bash
kubectl delete ns apps
helm -n swa-system uninstall swa-agent swa-server
```

---

## AI agents → MCP server with SPIFFE identities (`ai-agents/`)

**Story:** three Claude agents and an MCP server run in k3s. None of them has a stored credential. Each one:
1. Gets its secrets at startup: SPIFFE JWT-SVID (aud `conjur`) → Idira Secrets Manager `authn-jwt/secureWorkloadAccess` → reads only the variables it is permitted (synced from Privilege Cloud safe `docker-demo-swa`).
2. Calls the MCP server with a JWT-SVID whose audience is the **MCP server's own SPIFFE ID**. The server validates it with `swa-agent api validate jwt` and authorizes each tool call per caller SPIFFE ID.

| Workload | SPIFFE ID (`spiffe://bt-demo.lab/k8s-quick-setup-ng/…`) | Secrets Manager access | MCP tools |
|---|---|---|---|
| MCP server | `ns/tools/sa/mcp-chat-tools` | postgres + redis passwords | (serves) |
| chat-assistant (`@assistant`) | `ns/agents/sa/chat-assistant` | anthropic-api-key | read_recent_messages, post_message |
| summarizer (`@summarize`) | `ns/agents/sa/summarizer` | anthropic-api-key | read_recent_messages, post_summary (**not** post_message) |
| ops-agent (`@ops`) | `ns/agents/sa/ops-agent` | anthropic-api-key | get_secret_status, list_workload_identities, get_authorization_policy, post_message |
| rogue Job | `ns/default/sa/default` | none | none (valid SVID, not authorized) |

The chat app (`apps/docker-demo-sa`) is unchanged: it still reads from Azure Key Vault via Entra federation.

### 1. Secrets Manager policy (VM, after `conjur login`)
```bash
cd ~/docker-demo/ai-agents/policy
conjur list | grep anthropic-api-key        # must show data/vault/docker-demo-swa/anthropic-api-key/password
conjur policy update -b data/swa/trust-domains/bt-demo.lab/workloads -f 01-agent-hosts.yml
conjur policy update -b data/swa/trust-domains/bt-demo.lab           -f 02-workloads-grant.yml
conjur policy update -b data/vault/docker-demo-swa                   -f 03-least-privilege.yml
```
If step 3 is rejected (vault-synced branches can restrict direct permits), fall back to granting the hosts into `data/vault/docker-demo-swa/delegation/consumers` (same pattern as the chat app). That is coarser: every member can read every account in the safe.

### 2. Build images (Mac)
```bash
cd ~/docker-demo
docker buildx build --platform linux/amd64 -t btbilltill/mcp-chat-tools:2 ai-agents/mcp-server --push
docker buildx build --platform linux/amd64 -t btbilltill/spiffe-agent:2   ai-agents/agent      --push
docker buildx build --platform linux/amd64 -t btbilltill/docker-demo:swa  .                    --push
```

### 3. Deploy (VM)
```bash
cd ~/docker-demo && git pull
kubectl apply -f ai-agents/k8s/ai-agents.yaml
kubectl -n apps rollout restart deploy docker-demo
kubectl -n tools logs deploy/mcp-chat-tools -c fetch-secrets
kubectl -n agents get pods
```

### 4. Demo script
- `@assistant what have people been talking about?` → answer posted as 🤖 chat-assistant; audit panel shows ALLOWED.
- `@summarize` → summary on the Summaries board.
- `@summarize post it in the chat` → audit panel shows **DENIED post_message** for agents/summarizer.
- `@ops are our database secrets in sync?` → Secrets Manager version + fingerprint (AKV copy if the optional federated credential exists).
- `kubectl apply -f ai-agents/k8s/rogue-agent.yaml` → a genuine SVID that is still DENIED on every tool.
- Click an audit entry to show the token mechanics (issuer, sub, aud = MCP server SPIFFE ID, 5-min expiry).

### Rotation
Agents and the MCP server read secrets at startup, so after rotating in Privilege Cloud:
```bash
kubectl -n tools  rollout restart deploy mcp-chat-tools
kubectl -n agents rollout restart deploy chat-assistant summarizer ops-agent
```

### Teardown
`kubectl delete -f ai-agents/k8s/ai-agents.yaml` (the Secrets Manager hosts can stay for the next run).

---

## Agent → tool authorization managed in Idira (Secure AI agents + Identity Broker)

Agent-to-tool access is **no longer hard-coded** in the MCP server. It is managed in Idira:

```
agent pod ──JWT-SVID (SPIFFE)──▶ Idira Identity Broker ──▶ mcp.tillson.dev (Cloudflare named tunnel) ──▶ MCP server (tools ns)
             no client secret     • authenticates SPIFFE ID     (public HTTPS)     • accepts only the broker
                                  • enforces access policy                           API key (fetched from the
                                  • audits every call                                vault via its own SPIFFE ID)
```

| Idira object | Where | Value |
|---|---|---|
| MCP server `chat-tools` | Manage > Inventory > AI > MCP servers | URL `https://mcp.tillson.dev/mcp`, auth **API key** (`Authorization: Bearer {credential}`) |
| Broker URL | (same, Details tab) | `https://bt-test.data.aigw.cyberark.cloud/mcp/chat-tools` |
| Agents `chat-assistant`, `summarizer`, `ops-agent` | Manage > Inventory > AI > Managed AI agents | type Custom, auth **SPIFFE** = `spiffe://bt-demo.lab/k8s-quick-setup-ng/ns/agents/sa/<name>` |
| Autonomous access policies | Manage > Policies > AI agents access | one per agent (below) |
| Broker key | Privilege Cloud `docker-demo-swa` / `mcp-broker-api-key` | 64 hex chars, management **off**; same value in the MCP server registration |

| Policy | Tools (exposed by the broker as `<tool>__chat-tools`) |
|---|---|
| chat-assistant - chat-tools | whoami, get_my_mentions, read_recent_messages, post_message |
| summarizer - chat-tools | whoami, get_my_mentions, read_recent_messages, post_summary (**no post_message**) |
| ops-agent - chat-tools | whoami, get_my_mentions, post_message, get_secret_status, list_workload_identities, get_authorization_policy |

**Demo moves**
- Change what an agent can do live: edit its policy in Idira, no redeploy.
- `@summarize post it in the chat` is refused by Idira, not by our code.
- `kubectl apply -f ai-agents/k8s/rogue-agent.yaml`: a valid SPIFFE ID that is not a registered agent is refused at the broker, and the direct call that bypasses the broker is refused by the MCP server (401).
- Show the Idira audit (MCP server > Audit link) next to the chat app's "MCP server log".

**Gotchas**
- **Editing a registered MCP server in Idira does not work** (Edit's connection test sends no key and URL changes did not save, 2026-12-17). To change the URL: disable, delete, register again with the **same name** (keeps the broker URL), then re-add `chat-tools` with the same tools to each of the 3 policies. With the named tunnel this should not be needed any more.
- Paste the **broker** key (64 chars) when registering, not another key on the clipboard. The MCP server logs length and fingerprint of a rejected key to help.
- The agent registration shows one-time OAuth client credentials. Autonomous SPIFFE agents don't use them.
- Observed 2026-12-16: the broker accepted JWT-SVIDs with any audience on `initialize` (signature, issuer, SPIFFE ID and expiry are checked). Agents use the broker URL as audience anyway.
- Probe: `kubectl -n agents exec -i deploy/chat-assistant -c agent -- python - < ai-agents/tools/probe_broker.py`
- **After the Skytap VM was suspended** (e.g. overnight): the swa-server's TLS certificate can expire while suspended (seen 2026-12-17: expired 03:14 UTC). The server still looks healthy, but the node swa-agent shows `0/1` and logs `x509: certificate has expired`, so every workload fails with `no JWT-SVID`. Fix before a demo:
  ```bash
  kubectl -n swa-system rollout restart deploy swa-server && kubectl -n swa-system rollout status deploy swa-server
  kubectl -n swa-system delete pod -l app.kubernetes.io/name=swa-agent
  ```
  Running agents recover on their own (they retry every 4 s). Pods whose init container failed during the outage need a `rollout restart`.


---

## Public access: Cloudflare named tunnel `tillson-lab` (domain tillson.dev)

Cloudflare account bill.tillson.ri@gmail.com, Zero Trust Free. Tunnel `tillson-lab` (ID 42861e91-3171-44db-bfe3-4bf77f48e3e1), remotely managed:

| Hostname | Goes to | Protection |
|---|---|---|
| `mcp.tillson.dev` | `http://mcp-chat-tools.tools.svc.cluster.local:8080` | MCP server accepts only the Idira broker key (401 otherwise) |
| `chat.tillson.dev` | `http://docker-demo.apps.svc.cluster.local:80` | Cloudflare Access app `chat`, policy "Bill only" (email one-time PIN) |

- Runs as `tools/lab-tunnel` (`ai-agents/k8s/lab-tunnel.yaml`), service account `tools/cloudflared`.
- Tunnel token: Privilege Cloud `docker-demo-swa / cloudflare-tunnel-token` (management off) → Secrets Manager → fetched at pod start with SPIFFE ID `…/ns/tools/sa/cloudflared` (policy files 05–07). No token in the cluster's config.
- Survives VM suspends/shutdowns: cloudflared reconnects with the same hostnames, so the Idira registration stays valid.
- To let someone else into the chat app: Zero Trust > Access > Applications > chat > policy "Bill only" > add their email.
- Rotate the token: Cloudflare tunnel page > Rotate token, update the Privilege Cloud account, `kubectl -n tools rollout restart deploy lab-tunnel`.

### After the VM resumes (Skytap suspends or shuts it down)
```bash
bash ~/docker-demo/ai-agents/tools/after-resume.sh
```
Restarts swa-server (its TLS cert can expire while suspended) and the node swa-agent, restarts any pod that failed while SPIFFE was down, and checks `https://mcp.tillson.dev/mcp` (expect 401).
