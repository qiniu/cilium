# External ingress bandwidth per LoadBalancer listener (opt-in, Linux IPv4)

Annotate the **Service**, not its Pods:

```yaml
metadata:
  annotations:
    qos.cilium.io/vip-ingress-bandwidth: 10M
spec:
  type: LoadBalancer
  externalTrafficPolicy: Cluster
```

The budget key is **published IPv4 VIP + L4 protocol + `spec.ports[].port`**, not a Service name, NodePort or targetPort. A scalar gives each of the Service's TCP/UDP/SCTP listeners its own budget. Two Services on one VIP can cap TCP/443 at 10M and TCP/8443 at 20M independently; an unannotated TCP/8080 is unaffected. Clients and 1 or 10 backends behind a listener share its one budget. Only claims for the **identical tuple** take the minimum: even an unannotated Service using that exact tuple cannot be distinguished on the wire. No EndpointSlice watch or SNAT gateway configuration is required.

To configure different rates on ports of a **single** Service, use the same annotation with a JSON object, for example:

```yaml
qos.cilium.io/vip-ingress-bandwidth: '{"tcp/443":"10M","udp/443":"5M","tcp/8443":"20M"}'
```

Only listed listeners are capped. Keys must be unique, lowercase `protocol/port` values declared in the Service spec. A malformed update keeps the existing limits for still-declared listeners where available; removing a port from the spec removes its claim. Internal traffic and response bodies do not consume the external upload budgets.

## Enforcement boundary

The optional DaemonSet watches Services and owns one host-netns nftables table, `ip cilium_vip_qos`. It matches the declared external input interfaces **and** external source prefixes in IPv4 PREROUTING at priority `-310`, before kube-proxy DNAT. A concatenated verdict map dispatches the original destination IP, transport protocol and destination port to a byte token bucket. Port matching requires a visible transport header (for fragmented IPv4, enable normal netfilter conntrack defragmentation before this hook, as used with kube-proxy). It doesn't match the Pod IP, backend identity, client source port, RFC1918 ranges, or all Service CIDRs. Only excess bytes are policed (packets dropped); admitted packets continue through the ordinary firewall, LB and policy path. It neither changes routing nor redirects packets around policy. Each listener chain has drop/pass counters. This is a **policer, not a queued shaper** or a minimum-throughput guarantee. TCP under overload can deliver less than the ceiling. nft byte buckets can accumulate approximately one second of local quota plus the explicit burst (max of 64 KiB and 50 ms of rate); compare steady-state windows, not the first burst. Internal traffic must not match the operator's external boundary.

Use on Linux L4 LB ingress nodes where the **original VIP and client are still visible** to netfilter. Validated with MetalLB L2, Kube-OVN, generic-veth Cilium and kube-proxy iptables. `externalTrafficPolicy` need not be Local. If an external appliance, XDP/BPF LB or OVN datapath has already translated or delivered the packet **before** this hook, deploying this on backend nodes cannot enforce the VIP limit. Put the limiter at the actual Linux ingress, or use the provider's own VIP QoS. For a Linux LB in a separate gateway netns it must run **in that netns**, not on the host's tunnel interface. The supplied manifest targets host-network ingress. Do not assign multiple independent netns the same budget-participant identity. Hostname-only/IPv6/`ipMode: Proxy` frontends are not supported. Service ClusterIPs, arbitrary `externalIPs` and NodePorts are not inferred to be published VIPs.

## One global ceiling, even with multiple ingress nodes

Configure the **same fixed ingress-node list** on all replicas. For a `B` byte/s listener and `N` participating nodes each gets `floor(B/N)` bytes/s, shared across all matching interfaces and clients on that node. All other nodes running the controller drop matching external traffic to the capped listener (no extra budget). Thus the steady-state sum cannot exceed `B` with uneven routing or backend scaling. This simple scheme **does not lend an idle node's share**. For a single active ingress configure one participant for the full rate; for active/active use the real participants, not the number of Pods. If a VIP can enter at an unmanaged node/appliance this guarantee does not apply. This initial implementation uses one participant list per deployment, not automatic leader or topology discovery.

Install on every possible entry node; gate advertising/opening ingress on successful reconciliation in your LB deployment. Watching an asynchronous Service API does not provide an atomic transaction with VIP advertisement or across nodes. New annotations and hot rate changes take effect after reconciliation; during a live rate decrease some nodes may briefly still have the old rate. **Drain/unpublish external traffic before changing membership or external-boundary configuration**, roll the DaemonSet, wait for convergence, then restore routing. Do not mix independent full-quota deployments serving the same VIP.

## Deployment

Requires Kubernetes Service list/watch, Linux nf_tables with the byte limit expression, `nft` supporting JSON/table comments/verdict maps, and `NET_ADMIN` in the host network namespace. The controller does not need Pod/EndpointSlice read permissions, Kubernetes write permissions or host filesystem mounts. Build from the repository root (`contrib/vip-qos/Dockerfile`), publish the image, and set its reference in a copy of `deploy.yaml`. The sample `vipq/controller:local` is a local test tag, **not** a published release.

```sh
kubectl -n kube-system create configmap vip-ingress-qos \
  --from-literal=INGRESS_NODES=lb-1,lb-2 \
  --from-literal=EXTERNAL_DEVICES=eth0 \
  --from-literal=EXTERNAL_CIDRS=192.0.2.0/24,198.51.100.0/24
kubectl apply -f contrib/vip-qos/deploy.yaml
kubectl -n kube-system rollout status ds/vip-ingress-qos
kubectl annotate svc frontend qos.cilium.io/vip-ingress-bandwidth=10M
```

Replace these example values. On an interface shared with cluster traffic, list **only known external sources**; use `0.0.0.0/0` only on a truly external-only interface. Rates are Kubernetes quantities in bits/s (`M`, not `Mi` for decimal Mbps), accepted range 8 kbit/s–100 Gbit/s in whole bytes. Update with `--overwrite`, remove with `kubectl annotate svc frontend qos.cilium.io/vip-ingress-bandwidth-`. Inspect `nft -j list table ip cilium_vip_qos` on the ingress nodes. A local chain is named `v_<hex IPv4>_<protocol>_<port>_<bytes per second>`. On first sync the controller atomically replaces its owned v1 IP-only table with the v2 tuple map. It does not keep an old catch-all rule for other ports; drain while upgrading distributed participants if the cutover must be coordinated. Invalid updates are reported and retain an existing cap for each still-declared listener where possible. Updates are atomic within a netns; unchanged listener chains keep their counters and tokens. A failed kernel transaction is retried. The ready probe reports initial sync/reconciliation and errors; it is not itself a traffic gate.

Normal restarts intentionally **leave installed limits in place**. For uninstall remove the annotations while the controller is running, verify the owned table is gone everywhere, then delete the DaemonSet/RBAC. If already stopped, run the binary with `--cleanup` once per affected host netns; it refuses to delete a foreign table. Only one writer is allowed per netns.

## Tests

Shared-VIP acceptance matrix for a two-node kind cluster with MetalLB L2 (steady-state kernel Mbps):

| Ingress setup | Ready backends | UDP/18080, cap 10M | UDP/18081, cap 15M | Internal upload to port 18080 |
| --- | ---: | ---: | ---: | ---: |
| Single announced ingress | 1 | 10.00 | 15.00 | 18.00 |
| Single announced ingress | 2 | 10.00 | ~15.00 | 18.00 |
| Two active ingress paths | 1 or 2 | 5.00 + 5.00 | 7.50 + 7.50 | 18.00 |

Both external clients offer 20M each per listener. A third, unannotated Service on UDP/18082 shares the VIP and remains uncapped. All three ports DNAT to the same targetPort 9000. Raising only A to 20M must not change B; removing A's annotation must deliver the offered ~40M to A with B still capped. The 18M internal value is delivered payload and is additional to the external budget. The independent GitHub workflow `External VIP ingress bandwidth` exercises the same tests on kind with its default primary CNI.

- `PRIVILEGED_TESTS=1 go test -count=1 -v ./contrib/vip-qos` tests planning, fixed shares, shared-IP conflicts, invalid values, real nft transactions and rollback/repair in an isolated netns.
- `test/kind.py` provisions temporary **real** `LoadBalancer` Services with `Cluster` policy and uses the controller-published IPv4 addresses. The `l2` case uses the advertised VIPs with **no client routes added**. MetalLB allocates the same VIP to all three Services using its shared-IP annotation. Two external senders overload the listeners concurrently; an internal Pod uploads to the same VIP concurrently. Check one backend, then two backends on different nodes, raise only A's cap and remove it, verifying A/B independently at the receivers and at the ingress hooks. The `multi` case repeats with two budget participants; only in this test, steer each test client's `/32` route to a different ingress node to deterministically exercise both next hops. This is a test of aggregate budgeting, not BGP convergence.
- `test/tcp.sh` checks real TCP VIP upload with drops under overload and an independently flowing download. These tests are for a **disposable cluster**; they create Services/Pods and use real published VIPs, and may cost money on a cloud provider.

For kind: have `<CLUSTER>-worker` and `<CLUSTER>-control-plane`, a functioning L4 LB controller and a pool with at least one available, shareable IPv4 VIP on the kind network. For `l2`, configure the worker as the single announcer/budget participant. Preload `python:3.13-slim` in Docker and both nodes, and an iperf3 image for the TCP probe. Create two external Docker client containers on `kind` with `ip`, iperf3 and `NET_ADMIN` (needed for the multipath fixture only). Configure their addresses in `EXTERNAL_CIDRS`. The UDP senders run in these clients' network namespaces. No bandwidth annotation is needed on any backend Pod.

```sh
export CLUSTER=vipq CLIENTS=vipq-client1,vipq-client2  # dedicated test clients
MODE=l2 python3 contrib/vip-qos/test/kind.py
CLIENT=vipq-client1 IPERF_IMAGE=qos74/iperf:local bash contrib/vip-qos/test/tcp.sh
# After VIPs have been withdrawn, configure INGRESS_NODES for both nodes,
# roll vip-ingress-qos and wait for it to be ready before starting:
MODE=multi python3 contrib/vip-qos/test/kind.py
```
