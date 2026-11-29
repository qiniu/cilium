# External ingress bandwidth per LoadBalancer Service (opt-in, Linux IPv4)

Set **one scalar annotation per Service**. Ports are discovered from the existing Service spec, not from a second annotation or JSON configuration:

```yaml
metadata:
  annotations:
    qos.cilium.io/vip-ingress-bandwidth: 100M
spec:
  type: LoadBalancer
  externalTrafficPolicy: Cluster
  ports:
    - {name: https, protocol: TCP, port: 443, targetPort: 9443}
    - {name: alt, protocol: TCP, port: 8443, targetPort: 9443}
```

**Packet identification** is by the original published IPv4 address, L4 protocol and `spec.ports[].port`. **Accounting** is by Service identity (namespace, name and UID). All ports, protocols, published IPs, clients and backends of this Service share **one** external ingress budget. In the example, TCP/443 and TCP/8443 can together use 100M, not 100M each. A different Service publishing TCP/8080 on the same IP can have its own 10M budget. A third, unannotated Service on a distinct listener is not capped. There is no EndpointSlice watch. Adding/removing a port updates the dispatch map without resetting the Service bucket. The old per-port JSON syntax is not accepted.

If a provider allows two Services to claim an *identical* VIP/protocol/port, packets cannot distinguish the intended Service: matching traffic must pass each annotated claimant's bucket, not pick one by informer order. An unannotated Service on such an identical tuple cannot bypass an annotated claimant. Prefer disjoint listeners for independently accountable Services.

## Enforcement boundary

The optional DaemonSet owns the `ip cilium_vip_qos` nftables table in the host netns. At IPv4 PREROUTING priority `-310` it matches the declared external input interfaces **and** external source prefixes. A concatenated verdict map sends each listener to the chain of the corresponding Service before DNAT. Use normal netfilter conntrack defragmentation for fragmented IPv4. Internal access to the same VIP and outbound responses do not consume the external upload budget. This is separate from Pod QoS and does not configure SNAT gateway QoS.

Each Service chain has a byte policer and drop/pass counters. Admitted packets continue through the ordinary firewall, LB and policy path. Excess packets are dropped, not queued: there is no minimum-throughput guarantee. An idle nft byte bucket can accumulate approximately one second of local quota plus the explicit burst (max of 64 KiB and 50 ms of rate). Measure steady-state traffic rather than the initial burst.

Requires the **original VIP and client** at the Linux ingress hook. `externalTrafficPolicy` need not be Local. An external appliance, XDP/BPF LB or OVN forwarding before this hook cannot be accounted for after translation on backend nodes. Run the limiter at the actual Linux ingress, or use provider-native QoS. For a gateway in a separate netns, enforce there, not on the host tunnel interface. The manifest targets host-network ingress. Hostname-only/IPv6/`ipMode: Proxy` frontends, arbitrary `externalIPs`, NodePorts and ClusterIPs are not supported public frontends.

## Global ceiling

Configure the **same fixed ingress-node list** on all replicas. For a `B` byte/s Service and `N` participants each gets `floor(B/N)` bytes/s, shared across every listener of that Service on that node. Other managed nodes drop matching external traffic to its listeners (no extra budget). There is no dependence on backend count, and no borrowing from idle nodes. For a single active ingress configure one participant for the full rate. Deploy wherever the VIP can enter, one independent netns per budget participant. Gate advertisement on readiness where needed. Service watches are asynchronous: circuit-wide updates are not instantaneous. Drain/unpublish before changing membership or external-boundary configuration, then roll all replicas before restoring traffic.

## Deployment

Requires Service list/watch, Linux nf_tables with the byte limit expression, `nft` supporting JSON/table comments/verdict maps and `NET_ADMIN` in the ingress netns. No Pod/EndpointSlice permissions, Kubernetes write permissions or host filesystem mounts are needed. Build from the repository root (`contrib/vip-qos/Dockerfile`), publish the image and set its reference in `deploy.yaml`; `vipq/controller:local` is a test tag.

```sh
kubectl -n kube-system create configmap vip-ingress-qos \
  --from-literal=INGRESS_NODES=lb-1,lb-2 \
  --from-literal=EXTERNAL_DEVICES=eth0 \
  --from-literal=EXTERNAL_CIDRS=192.0.2.0/24,198.51.100.0/24
kubectl apply -f contrib/vip-qos/deploy.yaml
kubectl -n kube-system rollout status ds/vip-ingress-qos
kubectl annotate svc frontend qos.cilium.io/vip-ingress-bandwidth=100M
```

Replace these example values. On shared interfaces list only known external sources; use `0.0.0.0/0` only on a truly external-only interface. Rates are Kubernetes quantities in bits/s (`M`, not `Mi` for decimal Mbps), accepted range 8 kbit/s–100 Gbit/s in whole bytes. Update with `--overwrite`; remove with `kubectl annotate svc frontend qos.cilium.io/vip-ingress-bandwidth-`. Inspect `nft -j list table ip cilium_vip_qos`. Local chain names are `s_<sha256(namespace/name/uid)>_<bytes per second>`. Changes are atomic within a netns; a malformed value reports an error and keeps a previously installed Service rate if available. A new Service UID cannot inherit a deleted Service's cached quota. Unchanged Service chains retain counters/tokens. Failed transactions are retried. The ready probe reports local reconciliation, not convergence across LB nodes.

On first sync an owned v1 (per IP) or v2 (per listener) table is atomically replaced by v3. Convert any experimental per-port JSON annotations to scalar rates **before upgrading**; old buckets cannot be carried forward into the new accounting model. Normal restarts preserve limits. For uninstall remove the annotations while the controller runs, verify the table is gone everywhere, then remove the DaemonSet/RBAC. If already stopped, run the binary with `--cleanup` once per affected netns; foreign tables are not deleted.

## Verification

- `PRIVILEGED_TESTS=1 go test -count=1 -v ./contrib/vip-qos`: Service ownership, listener/protocol discovery, ambiguous tuples, invalid values, real nft transactions/rollback, port changes retaining the bucket, migration, and same-port TCP/UDP isolation.
- `test/kind.py`: three real MetalLB `Cluster` Services publish the **same VIP**. Two clients upload concurrently to A's **two different ports** (UDP/18080 and UDP/18083, **100M total**, offered 125M per client); B's UDP/18081 has **10M independently**, and unannotated UDP/18082 remains uncapped. All ports DNAT to the same targetPort 9000. After the one-backend baseline, use two live backends and keep the same seven UDP senders and sockets running through three cases:

  | Window | A, both ports combined | B | Unannotated / internal controls |
  | --- | ---: | ---: | --- |
  | Baseline | 100 Mbps | 10 Mbps | 40 / 18 Mbps offered |
  | Hot update ×2 | 200 Mbps | 20 Mbps | unchanged |
  | Restore original | 100 Mbps | 10 Mbps | unchanged |

  Update only the two Service annotations; do not recreate Services or backends. Wait for all ingress nodes to show the intended local shares and allow fresh token buckets to settle before each measurement. Each window has its own payload tags and kernel counter deltas. Both external clients and both backends must deliver data, and the per-Service sum must meet the configured rate. The separate A-only rate-change and annotation-removal cases still check isolation from B. L2 mode uses the advertised address with no route changes. Multi mode deliberately steers two clients to different ingress nodes to verify budget sharing, not BGP convergence.
- `test/tcp.sh`: TCP upload to a real VIP is policed, while its response body is not. These disposable fixtures create LoadBalancer Services (possibly billable).

Use two kind nodes named `<CLUSTER>-worker` and `<CLUSTER>-control-plane`, a working L4 LB controller supporting MetalLB shared-IP annotations and a free shareable IPv4 VIP. For L2 use the worker as the single announcer/budget participant. Preload `python:3.13-slim` in Docker and both nodes, and an iperf3 image for TCP. Create two external Docker clients on `kind` with `ip`, iperf3 and `NET_ADMIN` for the multipath fixture; include their IPs in `EXTERNAL_CIDRS`. No backend Pod annotations are required.

```sh
export CLUSTER=vipq CLIENTS=vipq-client1,vipq-client2
MODE=l2 python3 contrib/vip-qos/test/kind.py
CLIENT=vipq-client1 IPERF_IMAGE=qos74/iperf:local bash contrib/vip-qos/test/tcp.sh
# After withdrawal, configure both ingress participants and roll the DaemonSet.
MODE=multi python3 contrib/vip-qos/test/kind.py
```
