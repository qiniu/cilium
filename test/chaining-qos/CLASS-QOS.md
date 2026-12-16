# Generic-veth class QoS

`class-kind.sh` exercises the **agent-installed** queues, with no `SO_PRIORITY` and no manual `tc` rules. The two Kubernetes values are defaults; the two north-south values override rather than consume those defaults. Rates are decimal megabits/s from the Pod's perspective. The example uses these annotations on the limited Pod:

```yaml
metadata:
  annotations:
    kubernetes.io/ingress-bandwidth: 100M
    kubernetes.io/egress-bandwidth: 200M
    qos.cilium.io/north-south-ingress-bandwidth: 10M
    qos.cilium.io/north-south-egress-bandwidth: 20M
```

## Requirements

Use a disposable two-node, IPv4 kind/Kube-OVN cluster with this agent **and its corresponding BPF sources**. Enable bandwidth manager, `generic-veth` chaining and legacy host routing. Native VPC may be on. Set the following Cilium ConfigMap key (Helm: under `extraConfig`), then roll the agents:

```yaml
enable-chained-qos-north-south: "true"
```

There is no list of prefixes. The endpoint program (`qos_north_south()` in `bpf/bpf_lxc.c`) classifies each packet by the **security identity of its peer** in the ipcache, the same lookup policy uses. The peer is the address the packet has on the Pod's veth: the destination on egress, before any SNAT; the source on ingress, after any DNAT.

| Direction | Peer | Limit | Queue |
| --- | --- | --- | --- |
| Default out | inside the cluster | `kubernetes.io/egress-bandwidth` | HTB class `c1:10` on the endpoint's IFB |
| North-south out | outside the cluster | `qos.cilium.io/north-south-egress-bandwidth` | HTB class `c1:20` on the endpoint's IFB |
| Default in | inside the cluster | `kubernetes.io/ingress-bandwidth` | first of a pair of PRIO bands on the host-side veth |
| North-south in | outside the cluster | `qos.cilium.io/north-south-ingress-bandwidth` | second band of that pair |

`identity_is_cluster()` in `bpf/lib/identity.h` decides what is inside: everything but world and the identities of local scope.

| Peer | Identity | Class |
| --- | --- | --- |
| No more specific entry in the ipcache | `reserved:world` 2; `world-ipv4` 9 and `world-ipv6` 10 with dual stack | north-south |
| `toCIDR`/`fromCIDR`, `toFQDNs` and CIDR groups of a network policy; an API server outside the cluster | local scope, `0x01000001`–`0x01FFFFFF`, with `reserved:world` | north-south |
| Pod that is a Cilium endpoint | global, `k8s:` labels, 256 and up; 100–255 for well-known and user-reserved ones | default |
| Endpoint without labels yet | `reserved:init` 5 | default |
| Address of this node in the ipcache (InternalIP, `cilium_host`) | `reserved:host` 1 | default |
| Other node | `reserved:remote-node` 6, or `0x02000001`–`0x02FFFFFF` | default |
| API server on a node | `reserved:kube-apiserver` 7 | default |
| `reserved:unmanaged` 3, `reserved:health` 4, `reserved:ingress` 8 | reserved | default |
| Service address | none of its own; the entry without port in the service map | default |
| Not IP | | default |

Not queued at all: traffic of the local host to the Pod (marked by iptables, so the ingress path takes it as `reserved:host` without a lookup) and L7-proxied traffic.

What follows from that:

- A cluster address that is not in the ipcache, or only covered by a CIDR of a policy, is north-south. Known cases: a Pod that is not a Cilium endpoint, such as one created before chaining was set up; the OVN join address of a node (`ovn0`).
- A Service address is found in the service map where kube-proxy or Kube-OVN translates it instead of Cilium, which is always so for native-VPC endpoints. The agent only keeps that entry with `default-lb-service-ipam: lbipam`, the default, or for a Service with one of Cilium's load balancer classes. Without it the address is north-south.
- If a load balancer rewrites the source to the InternalIP of a node, the traffic is not north-south. If it rewrites it to the join address, it is.
- With native VPC the identities of Pods are in the ipcache scoped by VNI and the others in the global one; the former is looked up first.
- Pods of another cluster of a cluster mesh have global identities: default.
- A root qdisc somebody else put on the host-side veth is never replaced: the ingress limits of that Pod, default and north-south, are not applied and the agent logs an error.
- `bandwidth.cilium.io/priority` has no effect on the egress of a Pod with a north-south egress override: `skb->priority` selects the class on the IFB instead. See [#83](https://github.com/qiniu/cilium/issues/83).
- Without a default, traffic that is not north-south is not rate-limited. With no override for a direction at all, its existing Kubernetes annotation still limits all traffic as one aggregate, exactly as before. L7 proxies are not covered.

## Run

Preload an image containing `iperf3` and `cat` on both nodes. Start a Docker container with `iperf3 -s -J` on the kind network, with `NET_ADMIN` for a test route in that container only. An external Service IP must be reachable through the backend node with `externalTrafficPolicy: Local`; the verified setup used kube-proxy in iptables mode.

```sh
export CLUSTER=qos78 IMAGE=qos74/iperf:local EXTERNAL=qos78-external
bash test/chaining-qos/class-kind.sh
```

The script creates a fresh namespace, a limited backend on the worker, a peer on the control-plane node, and a Service with a test external IP. The same four concurrent TCP connections stay open on the same Pod across three steady-state windows:

| Window | Default in / out (Mbps) | North-south in / out (Mbps) |
| --- | ---: | ---: |
| Initial | 100 / 200 | 10 / 20 |
| Hot update ×2 | 200 / 400 | 20 / 40 |
| Restore original | 100 / 200 | 10 / 20 |

Each transition updates all four annotations in a single request. Before measuring, the test rediscovers the endpoint IFB and waits for both direction trees to show the expected ceilings. For each of the 12 measurements it checks receiver interval throughput (90–105% of cap, allowing for headers) and byte deltas on that window's own queues (95–105%). It also verifies the connection tuples for SNAT and source-preserving DNAT. `DURATION` is the measurement time **per window** (default 15 seconds). Raw iperf JSON and per-window `tc` snapshots and timestamps remain in the printed artifacts directory. To test drift repair, the fixture changes just the external egress class rate from 20M to 2M while leaving its ceiling at 20M. It measures the reduced TCP throughput, triggers reconciliation using an equivalent quantity (`20000k`), and checks both the kernel rate/ceiling and recovered receiver throughput. This tests repair on reconciliation, not periodic drift detection. Additional lifecycle checks install and remove a deny policy, test a real node-originated connection, and measure receiver intervals on one external connection across a class-rate change and fallback to a legacy direction total. The test checks that the class IFB is gone, the veth has its aggregate FQ again, and simultaneous internal and external uploads share one legacy ingress cap after the overrides are removed. Last, with a north-south ingress override and no default, an internal upload is not limited while an external one is. The namespace and external peer route are removed on exit. This is a bandwidth ceiling, not a minimum-rate guarantee on an undersized cluster.

Which peer gets which queue is tested without a cluster by `bpf/tests/lxc_chained_qos_classes.c`: a Pod, world and a CIDR identity in both directions, and a Service address as a source. The lookups scoped by VNI of native VPC are not part of it.
