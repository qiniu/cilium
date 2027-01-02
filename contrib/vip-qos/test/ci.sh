#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Set up the LB fixture ONLY on the disposable kind cluster created by CI.
set -euo pipefail
: "${CLUSTER:?}" "${METALLB_MANIFEST:?}" "${PY_IMAGE:?}"
[[ $(kubectl config current-context) == "kind-$CLUSTER" ]]
worker=$CLUSTER-worker; control=$CLUSTER-control-plane
export CLIENT=$CLUSTER-client1 CLIENTS=$CLUSTER-client1,$CLUSTER-client2 IPERF_IMAGE=$PY_IMAGE
trap 'docker rm -f "$CLUSTER-client1" "$CLUSTER-client2" >/dev/null 2>&1 || :' EXIT
kind load docker-image --name "$CLUSTER" vipq/controller:local "$PY_IMAGE"
kubectl label node "$worker" vip-qos-entry=yes
kubectl apply -f "$METALLB_MANIFEST"
kubectl -n metallb-system patch ds speaker --type=merge -p '{"spec":{"template":{"spec":{"nodeSelector":{"vip-qos-entry":"yes"}}}}}'
kubectl -n metallb-system rollout status deploy/controller --timeout=5m
kubectl -n metallb-system rollout status ds/speaker --timeout=5m
pool=$(docker network inspect kind | python3 -c 'import json,sys,ipaddress; n,=[n for e in json.load(sys.stdin)[0]["IPAM"]["Config"] if (n:=ipaddress.ip_network(e["Subnet"])).version==4]; print(f"{n[-12]}-{n[-11]}")')
kubectl apply -f - <<EOF
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: vip-qos, namespace: metallb-system}
spec: {addresses: ["$pool"]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: vip-qos, namespace: metallb-system}
spec: {ipAddressPools: [vip-qos], nodeSelectors: [{matchLabels: {vip-qos-entry: "yes"}}]}
EOF
peers=()
for client in "$CLUSTER-client1" "$CLUSTER-client2"; do
    docker run -d --name "$client" --network kind --cap-add NET_ADMIN "$PY_IMAGE" sleep infinity
    peers+=("$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' "$client")/32")
done
kubectl -n kube-system create cm vip-ingress-qos --from-literal=INGRESS_NODES="$worker" --from-literal=EXTERNAL_DEVICES=eth0 --from-literal=EXTERNAL_CIDRS="${peers[0]},${peers[1]}"
kubectl apply -f contrib/vip-qos/deploy.yaml
kubectl -n kube-system rollout status ds/vip-ingress-qos --timeout=180s
MODE=l2 python3 contrib/vip-qos/test/kind.py
bash contrib/vip-qos/test/tcp.sh
# All test Services must be withdrawn before changing budget membership.
for prefix in vip-rate vip-tcp; do
    for ns in $(kubectl get ns -o name | grep "^namespace/$prefix-" || :); do kubectl wait --for=delete "$ns" --timeout=120s; done
done
kubectl -n kube-system patch cm vip-ingress-qos --type=merge -p "{\"data\":{\"INGRESS_NODES\":\"$worker,$control\"}}"
kubectl -n kube-system rollout restart ds/vip-ingress-qos
kubectl -n kube-system rollout status ds/vip-ingress-qos --timeout=180s
MODE=multi python3 contrib/vip-qos/test/kind.py
