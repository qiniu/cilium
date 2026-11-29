#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Single L2 ingress fixture. Verify TCP bulk upload is policed, while the
# same Service's response body is not charged to the ingress cap.
set -euo pipefail
: "${CLUSTER:?}" "${CLIENT:?external iperf3 container}" "${IPERF_IMAGE:?}"
k=(kubectl --context "kind-$CLUSTER"); ns="vip-tcp-$$"; p=("${k[@]}" -n "$ns"); dir=$(mktemp -d);echo "artifacts=$dir"
"${k[@]}" create ns "$ns";trap '"${k[@]}" delete ns "$ns" --wait=false >/dev/null' EXIT
"${p[@]}" run server --image="$IPERF_IMAGE" --image-pull-policy=IfNotPresent --restart=Never --command -- iperf3 -s -J
"${p[@]}" wait --for=condition=Ready pod/server --timeout=120s
"${p[@]}" expose pod server --type=LoadBalancer --port=5201 --name=vip
"${p[@]}" annotate svc vip qos.cilium.io/vip-ingress-bandwidth=10M
"${p[@]}" wait --for=jsonpath='{.status.loadBalancer.ingress[0].ip}' svc/vip --timeout=120s
vip=$("${p[@]}" get svc vip -o jsonpath='{.status.loadBalancer.ingress[0].ip}');backend=$("${p[@]}" get pod server -o jsonpath='{.status.podIP}')
uid=$("${p[@]}" get svc vip -o jsonpath='{.metadata.uid}')
chain="s_$(printf '%s' "$ns/vip/$uid" | sha256sum | cut -d' ' -f1)_1250000"
counters(){ docker exec "$CLUSTER-worker" nft -j list chain ip cilium_vip_qos "$chain"; }
deadline=$((SECONDS+30)); until counters >"$dir/before.json" 2>/dev/null;do ((SECONDS<deadline))||exit 1;sleep 1;done
# Publication, EndpointSlice programming and L2 advertisement are asynchronous.
# Establish a small control transfer before starting the measured connection.
deadline=$((SECONDS+60))
until docker exec "$CLIENT" iperf3 -c "$vip" -b 1M -t 1 --connect-timeout 2000 -J >"$dir/probe.json"; do
    ((SECONDS<deadline)) || { echo "published VIP not reachable: $dir/probe.json" >&2;exit 1; };sleep 1
done
counters >"$dir/before.json"
docker exec "$CLIENT" iperf3 -c "$vip" -t 15 --connect-timeout 5000 -J --get-server-output >"$dir/upload.json"
counters >"$dir/after.json"
docker exec "$CLIENT" iperf3 -c "$vip" -R -b 40M -t 6 --connect-timeout 5000 -J >"$dir/download.json"
python3 - "$dir" "$vip" "$backend" <<'PY'
import ipaddress,json,sys
from pathlib import Path
root,vip,backend=sys.argv[1:];p=Path(root)
def load(name): return json.loads((p/(name+'.json')).read_text())
def addr(s):
    a=ipaddress.ip_address(s);return str(getattr(a,'ipv4_mapped',None) or a)
def count(name,action):
    return sum(e['counter']['bytes'] for o in load(name)['nftables'] if 'rule' in o for r in [o['rule']['expr']] if any(action in x for x in r) for e in r if 'counter' in e)
r=load('upload');c,=r['start']['connected'];s,=r['server_output_json']['start']['connected'];assert addr(c['remote_host'])==vip and addr(s['local_host'])==backend
rx=r['end']['sum_received']; passed=count('after','return')-count('before','return');drops=count('after','drop')-count('before','drop')
# nft byte buckets can accumulate one rate unit plus explicit burst while idle.
assert rx['bytes']>0 and passed>=rx['bytes'] and drops>0
assert passed<=1250000*(rx['seconds']+1.1)+65536
reverse=load('download')['end']['sum_received']['bits_per_second']/1e6
assert reverse>30
print(f"TCP VIP {vip}: upload {rx['bits_per_second']/1e6:.2f} Mbps, over-limit {drops} bytes dropped; download {reverse:.2f} Mbps")
PY
