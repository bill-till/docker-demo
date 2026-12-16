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
