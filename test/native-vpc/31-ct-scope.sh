#!/usr/bin/env bash
# Run after 20-policies.sh. All four endpoints must share one node's CT maps.
set -eo pipefail
cd "$(dirname "$0")" && source ./lib.sh
port=${CT_SOURCE_PORT:-$((20000 + RANDOM % 10000))}
declare -A scope identity server_id
node=$(kubectl -n vpc-b get pod client -o jsonpath='{.spec.nodeName}')
agent=$(cilium_pod_on_node "$node")
for ns in vpc-b vpc-c; do
  for pod in client server; do
    if [[ $(kubectl -n "$ns" get pod "$pod" -o jsonpath='{.spec.nodeName}') != "$node" ]]; then
      fail "schedule vpc-b and vpc-c clients and servers on one node"
      exit 1
    fi
  done
  scope[$ns]=$(pod_vni "$ns" client)
  identity[$ns]=$(kubectl -n "$ns" get cep client -o jsonpath='{.status.identity.id}')
  [[ ${scope[$ns]} =~ ^[1-9][0-9]*$ && ${identity[$ns]} =~ ^[1-9][0-9]*$ ]]
  assert_eq "${scope[$ns]}" "$(pod_vni "$ns" server)" "$ns scope"
done
[[ ${scope[vpc-b]} != "${scope[vpc-c]}" && ${identity[vpc-b]} != "${identity[vpc-c]}" ]]
log "$node: TCP $CLIENT_IP:$port -> $SERVER_IP:$PORT_ALLOWED"
for ns in vpc-b vpc-c; do
  response=$(printf 'GET / HTTP/1.0\r\n\r\n' | kubectl -n "$ns" exec -i client -- nc -w 3 -p "$port" "$SERVER_IP" "$PORT_ALLOWED")
  assert_contains "$response" "hello from $ns" "$ns reply"
done
check_entry() {
  local prefix=$1 id=$2 count
  count=$(awk -v prefix="$prefix" -v id="$id" 'index($0,prefix)==1 && index($0," SourceSecurityID=" id " "){n++} END{print n+0}' <<<"$ct")
  assert_eq 1 "$count" "$prefix identity=$id"
}
ct=$(cilium_exec_pod "$agent" cilium-dbg bpf ct list global)
for ns in vpc-b vpc-c; do
  for dir in IN OUT; do
    for proto in TCP ICMP; do
      flow="$CLIENT_IP:$port -> $SERVER_IP:$PORT_ALLOWED"
      if [[ $proto == ICMP ]]; then flow="$CLIENT_IP:0 -> $SERVER_IP:0 related"; fi
      check_entry "vni=${scope[$ns]} $proto $dir $flow " "${identity[$ns]}"
    done
  done
done
assert_eq 4 "$(grep -Fc " $CLIENT_IP:$port -> $SERVER_IP:$PORT_ALLOWED " <<<"$ct")" 'exactly two TCP directions per VNI'

# Reverse the initiator: vpc-b/server allows TCP ingress only. Its UDP reply
# must be admitted by connection state, not an explicit ingress rule.
udp_port=18090
log "$node: UDP $SERVER_IP:$port -> $CLIENT_IP:$udp_port"
for ns in vpc-b vpc-c; do
  server_id[$ns]=$(kubectl -n "$ns" get cep server -o jsonpath='{.status.identity.id}')
  [[ ${server_id[$ns]} =~ ^[1-9][0-9]*$ ]]
  kubectl -n "$ns" exec client -- timeout 10 nc -u -l -p "$udp_port" -e head -n 1 &
  listener=$!
  sleep 1
  response=$(printf '%s\n' "$ns" | kubectl -n "$ns" exec -i server -- nc -u -p "$port" -w 2 "$CLIENT_IP" "$udp_port")
  wait "$listener"
  assert_eq "$ns" "$response" "$ns UDP reply"
done
ct=$(cilium_exec_pod "$agent" cilium-dbg bpf ct list global)
for ns in vpc-b vpc-c; do
  for dir in IN OUT; do
    check_entry "vni=${scope[$ns]} UDP $dir $SERVER_IP:$port -> $CLIENT_IP:$udp_port " "${server_id[$ns]}"
  done
done

# A closed UDP port produces an actual ICMP error. Check delivery, not just
# creation of the wildcard related key in the ANY map.
trace=$(mktemp)
kubectl -n "$CILIUM_NS" exec "$agent" -c cilium-agent -- cilium-dbg monitor -t trace -t drop >"$trace" 2>&1 &
monitor=$!
trap 'kill "$monitor" 2>/dev/null || :; wait "$monitor" 2>/dev/null || :; rm -f "$trace"' EXIT
for _ in {1..50}; do
  grep -q 'Listening for events' "$trace" && break
  sleep 0.2
done
grep -q 'Listening for events' "$trace" || { fail 'CT trace monitor did not start'; exit 1; }
for ns in vpc-b vpc-c; do
  ep=$(kubectl -n "$ns" get cep server -o jsonpath='{.status.id}')
  [[ $ep =~ ^[1-9][0-9]*$ ]]
  printf 'probe\n' | kubectl -n "$ns" exec -i server -- nc -u -p "$port" -w 1 "$CLIENT_IP" 18109
  if grep -F -- "-> endpoint $ep " "$trace" | grep -F "identity ${identity[$ns]}->${server_id[$ns]} state related " | grep -F "$CLIENT_IP -> $SERVER_IP icmp DestinationUnreachable(Port)" >/dev/null; then
    pass "$ns ICMP port unreachable delivered as related to endpoint $ep"
  else
    fail "$ns missing related ICMP delivery to endpoint $ep"
  fi
done

# An allowed connection in vpc-c must not authorize the same tuple in vpc-b.
flow="$CLIENT_IP:$port -> $SERVER_IP:$PORT_DENIED"
response=$(printf 'GET / HTTP/1.0\r\n\r\n' | kubectl -n vpc-c exec -i client -- nc -w 3 -p "$port" "$SERVER_IP" "$PORT_DENIED")
assert_contains "$response" 'hello from vpc-c' "vpc-c allows $flow"
if kubectl -n vpc-b exec client -- nc -z -w 2 -p "$port" "$SERVER_IP" "$PORT_DENIED"; then
  fail "vpc-b unexpectedly allowed $flow"
fi
assert_contains "$(grep -F 'drop (Policy denied)' "$trace" || true)" \
  "identity ${identity[vpc-b]}->${server_id[vpc-b]}: $flow tcp SYN" "vpc-b policy denied $flow"
ct=$(cilium_exec_pod "$agent" cilium-dbg bpf ct list global)
check_entry "vni=${scope[vpc-c]} TCP IN $flow " "${identity[vpc-c]}"
check_entry "vni=${scope[vpc-b]} TCP OUT $flow " "${identity[vpc-b]}"
assert_eq 0 "$(grep -Fc "vni=${scope[vpc-b]} TCP IN $flow " <<<"$ct")" 'no ingress CT for denied SYN'
summary
