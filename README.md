# Chat App — Zero Stored Secrets Demo

A real-time chat app on Kubernetes whose database and cache passwords are **never stored in the cluster, the image, or the manifests**.

```
Privilege Cloud safe docker-demo-swa          (source of truth: owned, audited, rotatable)
   └─ Idira Secrets Hub ──▶ Azure Key Vault bt-azure-vault-1   (where apps already read secrets)
                                   ▲
                                   │ Azure access token
                        Microsoft Entra ID  (trusts the SWA trust domain; no client secret)
                                   ▲
      pod ── SPIFFE JWT-SVID from Idira Secure Workload Access (SWA) agent
```

Each pod's init container (`fetch_secrets.py` in `swa-setup.yaml`):
1. asks the node's SWA agent for the pod's SPIFFE identity
   (`spiffe://bt-demo.lab/k8s-quick-setup-ng/ns/apps/sa/docker-demo-sa`),
2. exchanges it with Entra ID for a Key Vault token (workload identity federation),
3. reads the Secrets Hub-managed secrets and writes them to an in-memory volume.

`kubectl -n apps get secrets` returns nothing.

## Stack
- Node.js/Express + Socket.io (chat), PostgreSQL (messages), Redis (pub/sub)
- Idira Secure Workload Access (SPIFFE), Idira Secrets Hub, Privilege Cloud
- Azure Key Vault + Entra ID workload identity federation
- Kubernetes (k3s 1.35)

## Deploy
Prerequisites (see `RUNBOOK-SWA-SECRETSHUB.md`): SWA server + agent in `swa-system`, the `swa-agent`
CLI at `/usr/local/bin/swa-agent` on the node, Secrets Hub syncing `docker-demo-swa`, and the
`docker-demo-swa-akv` Entra app with its federated credential.

```bash
kubectl apply -f swa-setup.yaml
kubectl apply -f postgres-deployment.yaml -f redis-deployment.yaml -f chat-deployment.yaml
kubectl -n apps logs deploy/docker-demo -c fetch-secrets   # shows identity -> token -> secrets (no values)
```
Open `http://<node-ip>:32231`.

## Build
```bash
docker buildx build --platform linux/amd64 -t btbilltill/docker-demo:swa --push .
```
