#!/usr/bin/env bash
# Underlay plane (qbox/las#5717): a multus attachment on a kube-ovn vlan subnet
# is in no VPC. kube-ovn assigns an IP without a tunnel_key,
# and native-vpc admits its endpoint in Cilium's plain (non-VNI)
# scope instead of rejecting it:
#
#   * the pod starts (CNI ADD used to fail with "missing tunnel_key");
#   * this fixture uses a plain attachment and checks the primary's VNI if set;
#   * the plain endpoint's address is in the plain ipcache and its CiliumEndpoint
#     carries no VNI annotation - which is what other nodes read as plain;
#   * policy is enforced on the attachment by identity, which only works if
#     the peer's address resolves through that plain entry;
#   * all of it survives an agent restart and is gone after the pod is.
#
# Self-contained: creates its own provider network on a dummy uplink, and
# removes it at the end (KEEP=1 keeps it for inspection).
#
# shortcut: the dummy uplinks of two nodes are not connected, so both pods are
# pinned to one node; run on real vlan uplinks to cover the cross-node path.
set -euo pipefail
cd "$(dirname "$0")" && source ./lib.sh

NS=underlay-e2e
NAME=und-e2e
UPLINK=und-e2e0
PROVIDER="${NAME}.${NS}.ovn"
CIDR=198.51.100.0/24
PEER_IP=198.51.100.11
SRV_IP=198.51.100.12
NODE=$(kubectl get node -o jsonpath='{.items[0].metadata.name}')
AGENT=$(cilium_pod_on_node "$NODE")

crds=$(kubectl get crd network-attachment-definitions.k8s.cni.cncf.io provider-networks.kubeovn.io --ignore-not-found -o name)
if [[ $(wc -w <<<"$crds") -ne 2 ]]; then
  warn "multus or kube-ovn provider networks are not installed: skipping the underlay plane"
  exit 0
fi

agent() { cilium_exec_pod "$(cilium_pod_on_node "$NODE")" "$@"; }

# ep_field <ip> <python expr over e> - a field of the endpoint holding <ip>
ep_field() {
  agent cilium-dbg endpoint list -o json | IP="$1" EXPR="$2" python3 -c "
import json,os,sys
for e in json.load(sys.stdin):
    s=e['status']
    if any(a.get('ipv4')==os.environ['IP'] for a in s['networking']['addressing']):
        print(eval(os.environ['EXPR'])); break
"
}
VNI_LABELS="len([l for l in s['identity']['labels'] if l.startswith('vni:')])"

# Keep absent objects, missing keys and empty values distinct.
cep_vni() {
  kubectl -n "$NS" get cep -o json | python3 -c '
import json, sys
for cep in json.load(sys.stdin)["items"]:
    if any(a.get("ipv4") == sys.argv[1] for a in cep.get("status", {}).get("networking", {}).get("addressing", [])):
        annotations = cep["metadata"].get("annotations", {})
        key = "native-vpc.cilium.io/vni"
        print("vni=" + annotations[key] if key in annotations else "plain")
        break
else:
    print("absent")' "$1"
}

plain_entries() { agent cilium-dbg bpf ipcache list | awk -v ip="$1/32" '$1 == ip {n++} END {print n+0}'; }
scoped_entries() { agent cilium-dbg bpf ipcache list | awk -v ip="$1/32@vni:" 'index($1,ip)==1 {n++} END {print n+0}'; }

# A failed query must never satisfy an expected empty result or zero count.
check_state() {
  local expected=$1 description=$2 actual
  shift 2
  for _ in {1..15}; do
    actual=$("$@") || { fail "$description (query failed)"; return 1; }
    [[ "$actual" == "$expected" ]] && break
    sleep 1
  done
  assert_eq "$expected" "$actual" "$description"
}

created=()
uplink_nodes=()
create_resource() {
  local resource
  resource=$(kubectl create -f - -o name) || return 1
  created+=("$resource")
}

cleanup() {
  log "removing the underlay fixture"
  kubectl -n "$NS" delete pod peer server --ignore-not-found --timeout=120s || return 1
  kubectl -n "$NS" delete network-attachment-definition "$NAME" --ignore-not-found --timeout=120s || return 1
  # Stop on the first failure: the subnet finalizer still needs its vlan.
  for ((i=${#created[@]}-1; i>=0; i--)); do
    kubectl delete "${created[i]}" --ignore-not-found --timeout=120s || return 1
  done
  for node in "${uplink_nodes[@]}"; do
    cilium_exec_pod "$(cilium_pod_on_node "$node")" ip link del "$UPLINK" || return 1
  done
  kubectl delete ns "$NS" --ignore-not-found --timeout=120s || return 1
}

log "checking for existing resources before creating the fixture"
existing=$(kubectl get "namespace/$NS" "provider-network/$NAME" "vlan/$NAME" "subnet/$NAME" --ignore-not-found -o name)
[[ -z "$existing" ]] || { fail "refusing to reuse $existing"; exit 1; }
nodes=$(kubectl -n "$CILIUM_NS" get pod -l k8s-app=cilium -o jsonpath='{.items[*].spec.nodeName}')
[[ -n "$nodes" && -n "$AGENT" ]] || { fail "no Cilium agent"; exit 1; }
for node in $nodes; do
  links=$(cilium_exec_pod "$(cilium_pod_on_node "$node")" ip -o link show)
  if grep -Eq "^[0-9]+: ${UPLINK}[:@]" <<<"$links"; then
    fail "refusing to reuse $UPLINK on $node"
    exit 1
  fi
done

kubectl create namespace "$NS"
if [[ ${KEEP:-} != 1 ]]; then
  trap 'cleanup || { fail "fixture cleanup failed"; exit 1; }' EXIT
fi
for node in $nodes; do
  a=$(cilium_pod_on_node "$node")
  cilium_exec_pod "$a" ip link add "$UPLINK" type dummy
  uplink_nodes+=("$node")
  cilium_exec_pod "$a" ip link set "$UPLINK" up
done
create_resource <<EOF
apiVersion: kubeovn.io/v1
kind: ProviderNetwork
metadata: {name: ${NAME}}
spec: {defaultInterface: ${UPLINK}}
EOF
create_resource <<EOF
apiVersion: kubeovn.io/v1
kind: Vlan
metadata: {name: ${NAME}}
spec: {id: 0, provider: ${NAME}}
EOF
create_resource <<EOF
apiVersion: kubeovn.io/v1
kind: Subnet
metadata: {name: ${NAME}}
spec:
  protocol: IPv4
  provider: ${PROVIDER}
  vlan: ${NAME}
  cidrBlock: ${CIDR}
  gateway: 198.51.100.1
  disableGatewayCheck: true
  natOutgoing: false
EOF
kubectl create -f - <<EOF
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: ${NAME}, namespace: ${NS}}
spec:
  config: |
    {"cniVersion":"0.3.1","name":"${NAME}","plugins":[
      {"type":"kube-ovn","server_socket":"/run/openvswitch/kube-ovn-daemon.sock","provider":"${PROVIDER}"},
      {"type":"cilium-cni","chaining-mode":"generic-veth","secondary-interface":true}]}
EOF
kubectl wait "provider-network/$NAME" --for=jsonpath='{.status.ready}'=true --timeout=60s
for pod in peer:${PEER_IP} server:${SRV_IP}; do
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${pod%%:*}
  namespace: ${NS}
  labels: {app: ${pod%%:*}}
  annotations:
    k8s.v1.cni.cncf.io/networks: ${NS}/${NAME}
    ${PROVIDER}.kubernetes.io/ip_address: ${pod##*:}
spec:
  nodeName: ${NODE}
  terminationGracePeriodSeconds: 1
  containers:
  - name: c
    image: docker.io/library/busybox:1.36
    imagePullPolicy: IfNotPresent
    command: ["sh","-c","mkdir -p /www && echo ok > /www/index.html && httpd -p ${PORT_ALLOWED} -h /www && httpd -p ${PORT_DENIED} -h /www && sleep infinity"]
EOF
done

log "the pods start: the vlan attachment is admitted"
for pod in peer server; do
  wait_for_pod "$NS" "$pod" 45 && pass "${pod} is Running" || fail "${pod} did not start"
done
events=$(kubectl -n "$NS" get events | awk '/missing tunnel_key/ {n++} END {print n+0}')
assert_eq "0" "${events:-x}" "no CNI ADD was refused for a missing tunnel_key"

log "kube-ovn marks the attachment as vlan, not as a VPC"
ann=$(kubectl -n "$NS" get pod server -o jsonpath='{.metadata.annotations}')
assert_contains "$ann" "\"${PROVIDER}.kubernetes.io/ip_address\":\"${SRV_IP}\"" "the attachment provider owns the server IP"
[[ "$ann" != *"${PROVIDER}.kubernetes.io/tunnel_key"* ]] \
  && pass "the attachment carries no tunnel_key" || fail "the attachment carries a tunnel_key"

verify_state() {
  local when=$1 primary_ip primary_vni
  primary_ip=$(pod_ip "$NS" server)
  primary_vni=$(pod_vni "$NS" server)
  check_state 0 "${when}: the attachment's identity has no VNI label" ep_field "$SRV_IP" "$VNI_LABELS"
  check_state 1 "${when}: the attachment's address is in the plain ipcache" plain_entries "$SRV_IP"
  check_state 0 "${when}: and in no VNI scope" scoped_entries "$SRV_IP"
  check_state plain "${when}: the attachment CEP exists without a VNI key" cep_vni "$SRV_IP"
  if [[ -n "$primary_vni" ]]; then
    check_state 1 "${when}: the primary endpoint keeps its VPC identity" ep_field "$primary_ip" "$VNI_LABELS"
    check_state "vni=$primary_vni" "${when}: the primary CiliumEndpoint carries its VNI" cep_vni "$primary_ip"
    check_state 0 "${when}: the primary address is not in the plain ipcache" plain_entries "$primary_ip"
  else
    warn "the primary network of ${NS} is in no VPC: primary checks skipped"
  fi
}
verify_state "after ADD"

# Only the peer can report a failed connection. An exec error fails the test.
check_peer() {
  local expected=$1 port=$2 result
  result=$(kubectl -n "$NS" exec peer -- sh -c '
    if wget -q -T "$1" -O /dev/null "$2"; then echo open; else echo closed; fi
  ' sh "$TEST_TIMEOUT" "http://${SRV_IP}:${port}/") || { fail "exec peer failed for tcp/$port"; return 1; }
  assert_eq "$expected" "$result" "peer -> server attachment tcp/$port"
}

log "without a policy the attachment is reachable"
check_peer open "$PORT_ALLOWED"
check_peer open "$PORT_DENIED"

log "policy is enforced on the attachment, by the peer's identity"
kubectl apply -f - >/dev/null <<EOF
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: server, namespace: ${NS}}
spec:
  endpointSelector: {matchLabels: {app: server}}
  ingress:
  - fromEndpoints: [{matchLabels: {app: peer}}]
    toPorts: [{ports: [{port: "${PORT_ALLOWED}", protocol: TCP}]}]
EOF
sleep 6
check_peer open "$PORT_ALLOWED"
check_peer closed "$PORT_DENIED"

log "restarting the agent"
kubectl -n "$CILIUM_NS" delete "$AGENT" --wait=true >/dev/null 2>&1
kubectl -n "$CILIUM_NS" rollout status ds/cilium --timeout=180s >/dev/null 2>&1
for _ in $(seq 30); do [[ "$(agent cilium-dbg status --brief)" == "OK" ]] && break; sleep 4; done
assert_eq "OK" "$(agent cilium-dbg status --brief)" "the agent is healthy again"
verify_state "after restart"
check_peer open "$PORT_ALLOWED"
check_peer closed "$PORT_DENIED"

log "the agent does not complain about the attachment"
logs=$(kubectl -n "$CILIUM_NS" logs "$(cilium_pod_on_node "$NODE")" -c cilium-agent 2>/dev/null)
for pat in "missing tunnel_key" "missing a valid VNI" "skipping ipcache registration" "invalid VNI annotation"; do
  assert_eq "0" "$(echo "$logs" | grep -c "$pat" || true)" "no '${pat}' message"
done

log "deleting the pod removes everything it owned"
kubectl -n "$NS" delete pod server --wait=true --timeout=120s
check_state 0 "the plain ipcache entry is gone" plain_entries "$SRV_IP"
check_state "" "the endpoint is gone" ep_field "$SRV_IP" "e['id']"
check_state absent "the CiliumEndpoint is gone" cep_vni "$SRV_IP"
check_state 1 "the peer's entry is untouched" plain_entries "$PEER_IP"

if [[ ${KEEP:-} != 1 ]]; then
  trap - EXIT
  cleanup || fail "fixture cleanup failed"
fi
summary
