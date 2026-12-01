#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
# Disrupt only the two API server static Pods in this disposable kind cluster.
set -euo pipefail
cluster=${1:?kind cluster name}; ns=kube-system
k=(kubectl --context "kind-$cluster" -n "$ns")
manifest=/etc/kubernetes/manifests/kube-apiserver.yaml
saved=/etc/kubernetes/kube-apiserver.yaml.cilium-ha-test
paused=''; markers=()
log(){ printf '%s %s\n' "$(date -u +%T)" "$*"; }
node_exec(){ timeout 10s docker exec "$@"; }
restore(){
    [[ -z $paused ]] && return 0
    log "restoring API server on $paused"
    # The positional parameters are expanded by sh inside the node.
    # shellcheck disable=SC2016
    node_exec "$paused" sh -ec 'if test -f "$1"; then test ! -e "$2"; mv "$1" "$2"; fi' sh "$saved" "$manifest" || return 1
    paused=''
}
cleanup(){
    local rc=$?
    trap - EXIT INT TERM
    set +e
    restore || rc=1
    if ((${#markers[@]})); then
        "${k[@]}" --request-timeout=8s delete svc "${markers[@]}" --ignore-not-found --wait=false || rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
wait_for(){
    local end=$((SECONDS + $1)) label=$2; shift 2
    log "waiting: $label"
    until "$@"; do
        if (( SECONDS >= end )); then echo "Timed out: $label" >&2; return 1; fi
        sleep 2
    done
    log "ok: $label"
}

# Only use nodes actually reported by this cluster and positively identified
# as kind control planes. Never move a host or non-kind node manifest.
entries=$("${k[@]}" --request-timeout=10s get pods -l component=kube-apiserver -o json | jq -er '
  [.items[] | [.spec.nodeName,.status.podIP]] | sort | select(length==2 and (map(.[0])|unique|length)==2) | .[] | @tsv')
nodes=(); urls=()
while read -r node ip; do
    [[ $(docker inspect -f '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' "$node") == "$cluster" ]]
    [[ $(docker inspect -f '{{index .Config.Labels "io.x-k8s.kind.role"}}' "$node") == control-plane ]]
    node_exec "$node" test -f "$manifest"
    node_exec "$node" test ! -e "$saved"
    nodes+=("$node"); if [[ $ip == *:* ]]; then ip="[$ip]"; fi; urls+=("https://$ip:6443")
done <<< "$entries"
api_ready(){ "${k[@]}" --server="$1" --request-timeout=5s get --raw=/readyz >/dev/null; }
containers(){ node_exec "$1" crictl ps -q --label io.kubernetes.container.name=kube-apiserver; }
instance_down(){ local ids; ids=$(containers "$1") && [[ -z $ids ]]; }
# Use a fresh Service, not a cached health/status response, to verify that
# every agent can observe a Kubernetes write while one server is really down.
observed(){
    local node cid
    for node in "${agent_nodes[@]}"; do
        # Query the agent locally. kubectl exec also tests kubelet webhook
        # authorization, which can depend on the very API we took down.
        cid=$(node_exec "$node" crictl ps -q --label io.kubernetes.container.name=cilium-agent --label io.kubernetes.pod.namespace=kube-system) || return 1
        if [[ ! $cid =~ ^[[:xdigit:]]+$ ]]; then log "no unique running agent on $node"; return 1; fi
        # Match this round's Service by name: a reused ClusterIP may still be
        # listed under an old one.
        if ! node_exec "$node" crictl exec "$cid" cilium-dbg service list -o json |
            jq -e --argjson ips "$ips" --arg ns "$ns" --arg name "$marker" '
                [.[].status.realized | select(.flags.namespace==$ns and .flags.name==$name) | ."frontend-address".ip] as $seen |
                all($ips[]; . as $ip | $seen | index($ip)!=null)' >/dev/null; then
            log "agent on $node has not observed $marker ($ips) yet"; return 1
        fi
    done
}
node_names=$("${k[@]}" --request-timeout=10s get pods -l k8s-app=cilium -o json | jq -er '[.items[]|select(.metadata.deletionTimestamp==null)|.spec.nodeName] | unique | select(length>0) | .[]')
mapfile -t agent_nodes <<< "$node_names"
for node in "${agent_nodes[@]}"; do
    [[ $(docker inspect -f '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' "$node") == "$cluster" ]]
done
expected=$("${k[@]}" --request-timeout=10s get ds cilium -o jsonpath='{.status.desiredNumberScheduled}')
[[ ${#agent_nodes[@]} == "$expected" ]]
for i in 0 1; do
    target=${nodes[i]}; peer=${urls[1-i]}
    wait_for 30 "target ${urls[i]} ready" api_ready "${urls[i]}"
    wait_for 30 "peer $peer ready" api_ready "$peer"
    [[ -n $(containers "$target") ]]
    log "withdrawing $target static manifest (peer $peer)"
    paused=$target; node_exec "$target" mv "$manifest" "$saved"
    wait_for 60 "$target API container stopped" instance_down "$target"
    api_ready "$peer"
    service=$("${k[@]}" --server="$peer" --request-timeout=10s create -f - -o json <<'EOF'
apiVersion: v1
kind: Service
metadata:
  generateName: ci-apiserver-ha-
spec:
  ipFamilyPolicy: RequireDualStack
  selector: {k8s-app: kube-dns}
  ports: [{name: dns, port: 53, protocol: UDP, targetPort: 53}]
EOF
    )
    marker=$(jq -er .metadata.name <<< "$service"); markers+=("$marker")
    ips=$(jq -ec '.spec.clusterIPs|select(length==2)' <<< "$service")
    wait_for 90 "all ${#agent_nodes[@]} agents observe $marker $ips while $target is down" observed
    instance_down "$target"
    restore
    wait_for 90 "restored ${urls[i]} ready before proceeding" api_ready "${urls[i]}"
done
