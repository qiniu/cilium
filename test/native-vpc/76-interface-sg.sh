#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
#
# Per-interface security groups on Multus PTP attachments:
#
#   * each CNI interface gets its own endpoint and interface identity label;
#   * security-groups.las.qiniu.com/<ifname> is expanded into one identity
#     label per SG/NP, and CNPs select interfaces through those SG labels;
#   * one interface with multiple SGs gets the union of the selected CNPs;
#   * removing an SG from a Pod annotation updates the identity and policy;
#   * malformed annotations keep the last known labels;
#   * the labels and policy survive a Cilium agent restart.
#
# Requirements: Multus and the CNI ptp/host-local plugins on the test node.
# Run against a native-vpc cluster (or set KUBECONFIG):
#
#   ./76-interface-sg.sh
#
# CLIENT_IMAGE/SERVER_IMAGE may override the default busybox image.
set -euo pipefail
cd "$(dirname "$0")" && source ./lib.sh

NS=multus-sg-e2e
CLIENT=sg-client
SERVER=sg-server
CLIENT_IMAGE=${CLIENT_IMAGE:-docker.io/library/busybox:1.36}
SERVER_IMAGE=${SERVER_IMAGE:-docker.io/library/busybox:1.36}
NODE=$(kubectl get node -o jsonpath='{.items[0].metadata.name}')
AGENT=$(cilium_pod_on_node "$NODE")
CLIENT_NET1=10.203.1.11
CLIENT_NET2=10.203.2.11
SERVER_NET1=10.203.1.12
SERVER_NET2=10.203.2.12
GATEWAY_NET1=10.203.1.1
GATEWAY_NET2=10.203.2.1

multus_crd=$(kubectl get crd network-attachment-definitions.k8s.cni.cncf.io --ignore-not-found -o name)
if [[ -z "$multus_crd" ]]; then
  echo 'SKIP: Multus is not installed' >&2
  exit 77
fi
if [[ -z "$NODE" || -z "$AGENT" ]]; then
  fail "no Cilium agent found on the test node"
  exit 1
fi
if kubectl get namespace "$NS" >/dev/null 2>&1; then
  fail "namespace $NS already exists; remove it or set KEEP=0 after inspection"
  exit 1
fi

KUBEOVN=0
if kubectl get crd vpcs.kubeovn.io >/dev/null 2>&1; then
  KUBEOVN=1
fi

created_ns=0
cleanup() {
  if [[ ${KEEP:-} == 1 ]]; then
    return 0
  fi
  kubectl -n "$NS" delete pod "$CLIENT" "$SERVER" --ignore-not-found --timeout=120s >/dev/null 2>&1 || true
  kubectl -n "$NS" delete cnp --all --ignore-not-found --timeout=120s >/dev/null 2>&1 || true
  kubectl -n "$NS" delete network-attachment-definitions client-net1 client-net2 server-net1 server-net2 --ignore-not-found --timeout=120s >/dev/null 2>&1 || true
  if [[ $created_ns == 1 ]]; then
    kubectl delete namespace "$NS" --ignore-not-found --timeout=120s >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

cep_labels() {
  kubectl -n "$NS" get cep "$1" -o jsonpath='{.status.identity.labels}' 2>/dev/null
}

wait_cep_labels() {
  local cep=$1
  shift
  for _ in $(seq 1 60); do
    if labels_contain "$cep" "$@"; then return 0; fi
    sleep 1
  done
  return 1
}

wait_cep_labels_absent() {
  local cep=$1 labels
  shift
  for _ in $(seq 1 60); do
    if labels=$(cep_labels "$cep") && [[ -n "$labels" ]] &&
      python3 -c '
import json, sys
labels = json.loads(sys.argv[1])
def key(label): return label.split(":", 1)[-1].split("=", 1)[0]
expected = {key(label) for label in sys.argv[2:]}
sys.exit(not (isinstance(labels, list) and expected.isdisjoint(map(key, labels))))
' "$labels" "$@"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

labels_contain() {
  local cep=$1 labels
  shift
  labels=$(cep_labels "$cep") && [[ -n "$labels" ]] || return 1
  python3 -c 'import json,sys; got=set(json.loads(sys.argv[1])); sys.exit(0 if all(x in got for x in sys.argv[2:]) else 1)' "$labels" "$@"
}

reset_routes() {
  kubectl -n "$NS" exec "$CLIENT" -- sh -c "ip route del $SERVER_NET1/32 2>/dev/null; ip route del $SERVER_NET2/32 2>/dev/null; true"
  kubectl -n "$NS" exec "$SERVER" -- sh -c "${SERVER_IP_CMD[*]} route del $CLIENT_NET1/32 2>/dev/null; ${SERVER_IP_CMD[*]} route del $CLIENT_NET2/32 2>/dev/null; true"
}

run_case() {
  local name=$1 src_if=$2 dst_if=$3 port=$4 want=$5 target got
  reset_routes
  case "${src_if}-${dst_if}" in
    net1-net2)
      kubectl -n "$NS" exec "$CLIENT" -- ip route replace "$SERVER_NET2/32" via "$GATEWAY_NET1" dev net1 src "$CLIENT_NET1" >/dev/null
      kubectl -n "$NS" exec "$SERVER" -- "${SERVER_IP_CMD[@]}" route replace "$CLIENT_NET1/32" via "$GATEWAY_NET2" dev net2 src "$SERVER_NET2" >/dev/null
      target=$SERVER_NET2
      ;;
    net2-net1)
      kubectl -n "$NS" exec "$CLIENT" -- ip route replace "$SERVER_NET1/32" via "$GATEWAY_NET2" dev net2 src "$CLIENT_NET2" >/dev/null
      kubectl -n "$NS" exec "$SERVER" -- "${SERVER_IP_CMD[@]}" route replace "$CLIENT_NET2/32" via "$GATEWAY_NET1" dev net1 src "$SERVER_NET1" >/dev/null
      target=$SERVER_NET1
      ;;
    eth0-eth0) target=$SERVER_POD_IP ;;
    net1-net1) target=$SERVER_NET1 ;;
    net2-net2) target=$SERVER_NET2 ;;
    *) fail "unexpected interface pair ${src_if}-${dst_if}"; return 1 ;;
  esac

  if kubectl -n "$NS" exec "$CLIENT" -- wget -T 3 -q -O /dev/null "http://${target}:${port}/" >/dev/null 2>&1; then
    got=allow
  else
    got=deny
  fi
  assert_eq "$want" "$got" "$name"
}

log "creating namespace, fixed-IP PTP NADs and two three-interface pods on $NODE"
kubectl create namespace "$NS" >/dev/null
created_ns=1

for spec in "client-net1:$CLIENT_NET1:10.203.1.0/24" "server-net1:$SERVER_NET1:10.203.1.0/24" \
            "client-net2:$CLIENT_NET2:10.203.2.0/24" "server-net2:$SERVER_NET2:10.203.2.0/24"; do
  name=${spec%%:*}; rest=${spec#*:}; ip=${rest%%:*}; subnet=${rest##*:}
  gateway=${ip%.*}.1
  kubectl apply -f - >/dev/null <<EOF
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: ${name}, namespace: ${NS}}
spec:
  config: |
    {"cniVersion":"0.3.1","name":"${name}","plugins":[
      {"type":"ptp","ipam":{"type":"host-local","ranges":[[{"subnet":"${subnet}","rangeStart":"${ip}","rangeEnd":"${ip}","gateway":"${gateway}"}]]}},
      {"type":"cilium-cni","cniVersion":"0.3.1","chaining-mode":"generic-veth","secondary-interface":true}
    ]}
EOF
done

# Multus learns NADs through its informer. Wait for the API objects before
# creating Pods so the first CNI ADD does not race the Multus cache.
for nad in client-net1 client-net2 server-net1 server-net2; do
  kubectl -n "$NS" wait --for=create "network-attachment-definition/$nad" --timeout=30s >/dev/null
 done
# Multus thick mode keeps a local NAD cache. Restart it after creating the
# fixture so every replica starts with the current namespace/NAD set; waiting
# for API objects alone does not prove that cache is populated.
kubectl -n kube-system rollout restart ds/kube-multus-ds >/dev/null
kubectl -n kube-system rollout status ds/kube-multus-ds --timeout=120s >/dev/null
sleep 2

provider_annotations() {
  printf '    %s.%s.ovn.kubernetes.io/ip_address: "%s"\n' "$2" "$NS" "$1"
  printf '    %s.%s.ovn.kubernetes.io/tunnel_key: "1"\n' "$2" "$NS"
}

pod_annotations() {
  local net1_provider=client-net1 net2_provider=client-net2
  if [[ $1 == server ]]; then
    net1_provider=server-net1
    net2_provider=server-net2
  fi
  # The primary Cilium endpoint is also a native-vpc endpoint. Keep its VNI
  # explicit even when kube-ovn is installed as a non-primary CNI; the
  # provider-scoped keys below only describe the secondary interfaces.
  printf '    ovn.kubernetes.io/tunnel_key: "1"\n'
  if [[ $KUBEOVN == 1 ]]; then
    provider_annotations "$2" "$net1_provider"
    provider_annotations "$3" "$net2_provider"
  fi
  # The JSON network-selection form lets Multus pass distinct CNI_IFNAMEs
  # to the two delegates. `interface` is the NetworkSelectionElement field.
  printf "    k8s.v1.cni.cncf.io/networks: '[{\"name\":\"%s\",\"interface\":\"net1\"},{\"name\":\"%s\",\"interface\":\"net2\"}]'\\n" \
    "$net1_provider" "$net2_provider"
}

client_annotations=$(pod_annotations client "$CLIENT_NET1" "$CLIENT_NET2")
server_annotations=$(pod_annotations server "$SERVER_NET1" "$SERVER_NET2")

kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: ${SERVER}
  namespace: ${NS}
  labels:
    app: ${SERVER}
    las.qiniu.io/security-group-sg-legacy: "true"
  annotations:
${server_annotations}
spec:
  nodeName: ${NODE}
  terminationGracePeriodSeconds: 1
  containers:
    - name: server
      image: ${SERVER_IMAGE}
      imagePullPolicy: IfNotPresent
      command:
        - sh
        - -c
        - |
          if command -v httpd >/dev/null 2>&1; then
            mkdir -p /www; echo ok > /www/index.html; httpd -p 8080 -h /www; httpd -p 9090 -h /www
          else
            python3 -m http.server 8080 --bind 0.0.0.0 --directory / &
            python3 -m http.server 9090 --bind 0.0.0.0 --directory / &
          fi
          sleep 100000
      securityContext:
        capabilities: {add: ["NET_ADMIN", "NET_RAW"]}
---
apiVersion: v1
kind: Pod
metadata:
  name: ${CLIENT}
  namespace: ${NS}
  labels:
    app: ${CLIENT}
    las.qiniu.io/security-group-sg-legacy: "true"
  annotations:
${client_annotations}
spec:
  nodeName: ${NODE}
  terminationGracePeriodSeconds: 1
  containers:
    - name: client
      image: ${CLIENT_IMAGE}
      imagePullPolicy: IfNotPresent
      command: ["sh", "-c", "sleep infinity"]
      securityContext:
        capabilities: {add: ["NET_ADMIN", "NET_RAW"]}
EOF

for pod in "$CLIENT" "$SERVER"; do
  kubectl -n "$NS" wait --for=condition=Ready "pod/$pod" --timeout=120s
  pass "$pod is Ready"
done

CEPS=("$CLIENT" "$CLIENT.7.net1" "$CLIENT.7.net2" "$SERVER" "$SERVER.7.net1" "$SERVER.7.net2")
for cep in "${CEPS[@]}"; do
  iface=eth0
  if [[ $cep == *.7.* ]]; then iface=${cep##*.}; fi
  wait_cep_labels "$cep" "interface:io-cilium-native-vpc-interface=$iface" \
    && pass "$cep has interface $iface" || fail "$cep missing interface $iface"
done

for cep in "$CLIENT.7.net1" "$CLIENT.7.net2" "$SERVER.7.net1" "$SERVER.7.net2"; do
  labels=$(cep_labels "$cep")
  if python3 -c 'import json,sys; sys.exit(0 if not any(x.startswith("sg:") for x in json.loads(sys.argv[1])) else 1)' "$labels"; then
    pass "$cep starts without SG labels"
  else
    fail "$cep unexpectedly has SG labels"
  fi
done
for cep in "$CLIENT" "$SERVER"; do
  wait_cep_labels "$cep" 'sg:las.qiniu.io/security-group-sg-legacy=true' \
    && pass "$cep eth0 inherited the legacy LAS SG" || fail "$cep eth0 missed the legacy LAS SG"
done

if kubectl -n "$NS" exec "$SERVER" -- sh -c 'command -v ip' >/dev/null 2>&1; then
  SERVER_IP_CMD=(ip)
else
  kubectl -n "$NS" cp /bin/busybox "$SERVER:/tmp/busybox" >/dev/null
  kubectl -n "$NS" exec "$SERVER" -- chmod +x /tmp/busybox
  SERVER_IP_CMD=(/tmp/busybox ip)
fi

sleep 2
log "baseline connectivity without SG annotations"
run_case "baseline client net1 -> server net1:8080" net1 net1 8080 allow
run_case "baseline client net1 -> server net2:8080" net1 net2 8080 allow
run_case "baseline client net2 -> server net1:8080" net2 net1 8080 allow
run_case "baseline client net2 -> server net2:8080" net2 net2 8080 allow

log "creating per-SG CNPs"
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: sg-server-net1, namespace: multus-sg-e2e}
spec:
  endpointSelector:
    matchLabels: {las.qiniu.io/security-group-sg-server-net1: "true", io-cilium-native-vpc-interface: net1}
  ingress:
    - fromEndpoints:
        - matchLabels: {las.qiniu.io/security-group-sg-client-net1: "true", io-cilium-native-vpc-interface: net1}
      toPorts:
        - ports: [{port: "8080", protocol: TCP}]
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: sg-server-extra, namespace: multus-sg-e2e}
spec:
  endpointSelector:
    matchLabels: {las.qiniu.io/security-group-sg-server-extra: "true"}
  ingress:
    - fromEndpoints:
        - matchLabels: {las.qiniu.io/security-group-sg-client-extra: "true"}
      toPorts:
        - ports: [{port: "9090", protocol: TCP}]
---
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: sg-server-net2, namespace: multus-sg-e2e}
spec:
  endpointSelector:
    matchLabels: {las.qiniu.io/security-group-sg-server-net2: "true"}
  ingress:
    - fromEndpoints:
        - matchLabels: {las.qiniu.io/security-group-sg-client-net2: "true"}
      toPorts:
        - ports: [{port: "8080", protocol: TCP}]
---
# This uses the existing LAS Pod-level selector and proves it still matches
# the legacy SG identity on the primary eth0 endpoint.
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: sg-legacy-eth0, namespace: multus-sg-e2e}
spec:
  endpointSelector:
    matchLabels: {las.qiniu.io/security-group-sg-legacy: "true"}
  ingress:
    - fromEndpoints:
        - matchLabels: {las.qiniu.io/security-group-sg-legacy: "true"}
      toPorts:
        - ports: [{port: "8080", protocol: TCP}]
EOF

SERVER_POD_IP=$(kubectl -n "$NS" get pod "$SERVER" -o jsonpath='{.status.podIP}')
sleep 2
run_case "legacy LAS CNP allows eth0:8080" eth0 eth0 8080 allow
run_case "legacy LAS CNP denies eth0:9090" eth0 eth0 9090 deny

log "checking legacy Pod-label updates on eth0"
kubectl -n "$NS" label pod "$CLIENT" 'las.qiniu.io/security-group-sg-runtime=true' >/dev/null
wait_cep_labels "$CLIENT" 'sg:las.qiniu.io/security-group-sg-runtime=true' \
  && pass "legacy SG label added to eth0" || fail "legacy SG label did not reach eth0"
labels_contain "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-legacy=true' \
  && fail "legacy SG leaked to net1" || pass "legacy SG stayed off net1"
kubectl -n "$NS" label pod "$CLIENT" 'las.qiniu.io/security-group-sg-runtime-' >/dev/null
wait_cep_labels_absent "$CLIENT" 'sg:las.qiniu.io/security-group-sg-runtime=true' \
  && pass "legacy SG removal reached eth0" || fail "legacy SG removal did not reach eth0"

log "attaching SG lists to Pod interfaces"
kubectl -n "$NS" annotate pod "$CLIENT" --overwrite \
  'security-groups.las.qiniu.com/net1=["sg-client-net1","sg-client-extra"]' \
  'security-groups.las.qiniu.com/net2=["sg-client-net2"]' >/dev/null
kubectl -n "$NS" annotate pod "$SERVER" --overwrite \
  'security-groups.las.qiniu.com/net1=["sg-server-net1","sg-server-extra"]' \
  'security-groups.las.qiniu.com/net2=["sg-server-net2"]' >/dev/null

wait_cep_labels "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-client-net1=true' 'sg:las.qiniu.io/security-group-sg-client-extra=true' \
  && pass "client net1 has both SG labels" || fail "client net1 SG labels did not converge"
wait_cep_labels "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-net1=true' 'sg:las.qiniu.io/security-group-sg-server-extra=true' \
  && pass "server net1 has both SG labels" || fail "server net1 SG labels did not converge"
wait_cep_labels "$CLIENT.7.net2" 'sg:las.qiniu.io/security-group-sg-client-net2=true' && pass "client net2 has its SG label" || fail "client net2 SG label did not converge"
wait_cep_labels "$SERVER.7.net2" 'sg:las.qiniu.io/security-group-sg-server-net2=true' && pass "server net2 has its SG label" || fail "server net2 SG label did not converge"

# The primary endpoints intentionally carry the legacy Pod-level SG on eth0;
# only secondary endpoints must start without SG labels.

log "per-interface SG policy matrix"
run_case "policy client net1 -> server net1:8080" net1 net1 8080 allow
run_case "policy client net1 -> server net1:9090 (SG union)" net1 net1 9090 allow
run_case "policy client net2 -> server net2:8080" net2 net2 8080 allow
run_case "policy client net1 -> server net2:8080" net1 net2 8080 deny
run_case "policy client net2 -> server net1:8080" net2 net1 8080 deny
run_case "policy client net1 -> server net2:9090" net1 net2 9090 deny

log "checking explicit eth0 annotation overrides legacy labels"
kubectl -n "$NS" annotate pod "$CLIENT" --overwrite 'security-groups.las.qiniu.com/eth0=[]' >/dev/null
wait_cep_labels_absent "$CLIENT" 'sg:las.qiniu.io/security-group-sg-legacy=true' \
  && pass "empty eth0 annotation suppresses legacy SG" || fail "empty eth0 annotation did not suppress legacy SG"
kubectl -n "$NS" annotate pod "$CLIENT" 'security-groups.las.qiniu.com/eth0-' >/dev/null
wait_cep_labels "$CLIENT" 'sg:las.qiniu.io/security-group-sg-legacy=true' \
  && pass "removing eth0 annotation restores legacy SG" || fail "removing eth0 annotation did not restore legacy SG"

log "removing the extra SG from net1"
kubectl -n "$NS" annotate pod "$CLIENT" --overwrite 'security-groups.las.qiniu.com/net1=["sg-client-net1"]' >/dev/null
kubectl -n "$NS" annotate pod "$SERVER" --overwrite 'security-groups.las.qiniu.com/net1=["sg-server-net1"]' >/dev/null
wait_cep_labels_absent "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-client-extra=true' && pass "client extra SG label removed" || fail "client extra SG label not removed"
wait_cep_labels_absent "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-extra=true' && pass "server extra SG label removed" || fail "server extra SG label not removed"
run_case "after removal client net1 -> server net1:8080" net1 net1 8080 allow
run_case "after removal client net1 -> server net1:9090" net1 net1 9090 deny

log "malformed SG annotation keeps the previous labels"
bad_key="bad/key-$$"
kubectl -n "$NS" annotate pod "$SERVER" --overwrite "security-groups.las.qiniu.com/net1=[\"$bad_key\"]" >/dev/null
for attempt in $(seq 1 30); do
  if kubectl -n "$CILIUM_NS" logs "$AGENT" -c cilium-agent --since=1m | grep -F "$bad_key" >/dev/null; then
    pass "agent processed the malformed annotation"
    break
  fi
  if [[ $attempt == 30 ]]; then fail "agent did not log the malformed annotation"; fi
  sleep 1
done
labels_contain "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-net1=true' && pass "server net1 kept its previous SG label" || fail "server net1 lost its SG label"
run_case "invalid annotation client net1 -> server net1:8080" net1 net1 8080 allow
run_case "invalid annotation client net1 -> server net1:9090" net1 net1 9090 deny
kubectl -n "$NS" annotate pod "$SERVER" --overwrite 'security-groups.las.qiniu.com/net1=["sg-server-net1","sg-server-extra"]' >/dev/null
wait_cep_labels "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-extra=true' && pass "valid update after malformed annotation" || fail "SG recovery failed"
kubectl -n "$NS" annotate pod "$SERVER" --overwrite 'security-groups.las.qiniu.com/net1=["sg-server-net1"]' >/dev/null
wait_cep_labels_absent "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-extra=true' && pass "server net1 restored" || fail "server net1 restore failed"

log "restarting the Cilium agent"
old_agent=$(cilium_pod_on_node "$NODE")
kubectl -n "$CILIUM_NS" delete "$old_agent" --wait=true --timeout=60s >/dev/null
kubectl -n "$CILIUM_NS" wait --for=condition=Ready pod -l k8s-app=cilium --field-selector "spec.nodeName=$NODE" --timeout=180s >/dev/null
wait_cep_labels "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-client-net1=true' && pass "client SG label survived agent restart" || fail "client SG label lost on restart"
wait_cep_labels "$SERVER.7.net1" 'sg:las.qiniu.io/security-group-sg-server-net1=true' && pass "server SG label survived agent restart" || fail "server SG label lost on restart"
run_case "post-restart client net1 -> server net1:8080" net1 net1 8080 allow
run_case "post-restart client net1 -> server net1:9090" net1 net1 9090 deny
run_case "post-restart legacy SG allows eth0:8080" eth0 eth0 8080 allow

log "unbinding and rebinding the legacy peer after restart"
kubectl -n "$NS" label pod "$CLIENT" 'las.qiniu.io/security-group-sg-legacy-' >/dev/null
wait_cep_labels_absent "$CLIENT" 'sg:las.qiniu.io/security-group-sg-legacy=true' || fail "legacy SG was not removed"
run_case "unbound legacy peer cannot reach eth0:8080" eth0 eth0 8080 deny
run_case "legacy unbind leaves net1 policy intact" net1 net1 8080 allow
kubectl -n "$NS" label pod "$CLIENT" 'las.qiniu.io/security-group-sg-legacy=true' >/dev/null
wait_cep_labels "$CLIENT" 'sg:las.qiniu.io/security-group-sg-legacy=true' || fail "legacy SG was not rebound"
run_case "rebound legacy peer can reach eth0:8080" eth0 eth0 8080 allow

log "unbinding and rebinding the net1 peer after restart"
kubectl -n "$NS" annotate pod "$CLIENT" --overwrite 'security-groups.las.qiniu.com/net1=[]' >/dev/null
wait_cep_labels_absent "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-client-net1=true' || fail "net1 SG was not removed"
run_case "unbound peer cannot reach net1" net1 net1 8080 deny
run_case "net1 unbind leaves legacy policy intact" eth0 eth0 8080 allow
run_case "net1 unbind leaves net2 intact" net2 net2 8080 allow
kubectl -n "$NS" annotate pod "$CLIENT" --overwrite 'security-groups.las.qiniu.com/net1=["sg-client-net1"]' >/dev/null
wait_cep_labels "$CLIENT.7.net1" 'sg:las.qiniu.io/security-group-sg-client-net1=true' || fail "net1 SG was not rebound"
run_case "rebound peer can reach net1" net1 net1 8080 allow

reset_routes
summary
