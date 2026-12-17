#!/usr/bin/env bash
# Run on the VM after Skytap suspends/shuts it down, before a demo.
set -u
echo "== 1. SWA: fresh swa-server cert, re-attest the node agent"
kubectl -n swa-system rollout restart deploy swa-server
kubectl -n swa-system rollout status deploy swa-server --timeout=120s
kubectl -n swa-system delete pod -l app.kubernetes.io/name=swa-agent
kubectl -n swa-system rollout status ds/swa-agent --timeout=120s 2>/dev/null || sleep 30
kubectl -n swa-system get pods

echo "== 2. Restart deployments whose pods failed while SPIFFE was down"
for ns in apps tools agents; do
  bad=$(kubectl -n "$ns" get pods --no-headers 2>/dev/null | grep -vE " Running | Completed " | awk '{print $1}')
  for p in $bad; do
    d=$(kubectl -n "$ns" get pod "$p" -o jsonpath='{.metadata.ownerReferences[0].name}' | sed 's/-[a-z0-9]*$//')
    echo "restarting $ns/$d (pod $p not healthy)"; kubectl -n "$ns" rollout restart deploy "$d"
  done
done
sleep 30; kubectl get pods -n apps; kubectl get pods -n tools; kubectl get pods -n agents

echo "== 3. Public endpoints"
kubectl -n tools logs deploy/lab-tunnel --tail=2 2>/dev/null | cut -c1-120
curl -s -o /dev/null -w "mcp.tillson.dev  -> HTTP %{http_code} (expect 401)\n" -X POST https://mcp.tillson.dev/mcp
curl -s -o /dev/null -w "chat.tillson.dev -> HTTP %{http_code} (expect 302 to Cloudflare Access login)\n" https://chat.tillson.dev/
