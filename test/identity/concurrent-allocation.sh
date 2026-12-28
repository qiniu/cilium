#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run against a disposable two-node IPv4 CRD cluster with kubectl, jq and busybox:1.36.
# Usage: KUBECONFIG=... bash test/identity/concurrent-allocation.sh NODE1 NODE2
set -euo pipefail

if [[ $# != 2 || $1 == "$2" ]]; then
  echo "Usage: $0 NODE1 NODE2 (two distinct nodes)" >&2
  exit 2
fi
[[ $(kubectl -n kube-system get cm cilium-config -o jsonpath='{.data.identity-allocation-mode}') == crd ]]
ns=$(kubectl create -f - -o jsonpath='{.metadata.name}' <<EOF
apiVersion: v1
kind: Namespace
metadata:
  generateName: identity-reuse-
EOF
)
trap 'kubectl delete namespace "$ns" --wait=false' EXIT
k() { kubectl -n "$ns" "$@"; }
agent() {
  kubectl -n kube-system get pod -l k8s-app=cilium --field-selector "spec.nodeName=$1" -o jsonpath='{.items[0].metadata.name}'
}
local_agent=$(agent "$1")
remote_agent=$(agent "$2")

pod() {
  k run "$1" --image=busybox:1.36 --restart=Never --labels=app=identity-reuse \
    --overrides="$(jq -cn --arg node "$2" '{spec:{nodeName:$node}}')" \
    --command -- httpd -f -p 8080 -h /etc
}
ready_id() {
  k wait --for=condition=Ready "pod/$1" --timeout=90s >&2 || return 1
  k wait --for=create "cep/$1" --timeout=90s >&2 || return 1
  k wait --for=jsonpath='{.status.state}'=ready "cep/$1" --timeout=90s >&2 || return 1
  k get cep "$1" -o json | jq -er 'select(.status.state == "ready") | .status.identity.id | numbers | select(. > 255)'
}
# These are endpoint-manager counts. Allocator reference balancing is tested in pkg/allocator.
refs() {
  local count
  for _ in {1..30}; do
    count=$(kubectl -n kube-system exec "$1" -c cilium-agent -- cilium-dbg identity list --endpoints -o json |
      jq -r --argjson id "$id" '[.[] | select(.identity.id == $id) | .refCount][0] // 0')
    if [[ $count == "$2" ]]; then echo "$1: identity $id has $count endpoint references"; return; fi
    sleep 1
  done
  echo "$1: expected $2 references, got $count" >&2
  return 1
}
remove() {
  k delete pod "$1" --grace-period=1 --wait=true
  k wait --for=delete "cep/$1" --timeout=60s
}

# Start both local requests together. UT forces the exact lookup/lock interleaving.
pod first "$1" & pid=$!
pod second "$1"
wait "$pid"
id=$(ready_id first)
[[ $(ready_id second) == "$id" ]]
refs "$local_agent" 2
pod remote "$2"
[[ $(ready_id remote) == "$id" ]]
refs "$remote_agent" 1
remove first
refs "$local_agent" 1
[[ $(ready_id second) == "$id" ]]
ip=$(k get pod second -o jsonpath='{.status.podIP}')
k exec remote -- wget -q -T 10 -O - "http://$ip:8080/hostname" | grep -Fx second
kubectl get ciliumidentities -o json | jq -e --arg ns "$ns" --arg id "$id" '
  [.items[] | select(.["security-labels"]["k8s:io.kubernetes.pod.namespace"] == $ns and
                    .["security-labels"]["k8s:app"] == "identity-reuse") | .metadata.name] == [$id]'
remove second
refs "$local_agent" 0
remove remote
refs "$remote_agent" 0
for agent in "$local_agent" "$remote_agent"; do
  logs=$(kubectl -n kube-system logs "$agent" -c cilium-agent --since=10m)
  if grep -F "$ns" <<<"$logs" | grep -Ei 'Key allocation attempt failed|unable to release .*identity|unable to find key in local cache'; then
    exit 1
  fi
done
