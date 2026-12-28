.. only:: not (epub or latex or html)

    WARNING: You are looking at unreleased Cilium documentation.
    Please use the official rendered version released here:
    https://docs.cilium.io

.. _native_vpc:

**************************
Native VPC Mode (kube-ovn)
**************************

Cilium can run in native-vpc mode on top of a kube-ovn underlay that provides
multiple VPCs and overlapping subnets. The scope of a pod is its VNI (Virtual
Network Identifier): the tunnel key kube-ovn writes into the pod's
``tunnel_key`` annotation, which is the tunnel key of the pod's **VPC** (the
OVN logical router of the VPC). A VPC is the IP uniqueness boundary - subnets
of one VPC never overlap, different VPCs may - so the data-plane key is
(VNI, IP), i.e. (VPC, IP), never bare IP. All subnets of a VPC share one
scope, so a peer in any subnet of the same VPC is resolved with a single
lookup. Every control/cache/forwarding/observability consumer described below
uses that VNI scope.

kube-ovn releases before the VPC scope wrote the subnet (logical switch) key
instead, which split one VPC into one scope per subnet; see
`Scope changes`_ for moving running pods to the VPC key.

This document describes the tunnel_key contract between kube-ovn and Cilium,
and the recovery procedure when it is temporarily violated.

The tunnel_key annotation
=========================

kube-ovn writes the tunnel key of a pod's VPC (``Vpc.status.tunnelKey``) as
the pod annotation ``ovn.kubernetes.io/tunnel_key`` (the annotation key is
configurable on the Cilium side via ``--native-vpc-vni-annotation``). Cilium
reads this annotation to place the pod in its VPC/VNI scope:

* endpoint creation reads it into the endpoint's ``VNIID``;
* the pod watcher reads it to register VNI-scoped ipcache entries;
* the datapath loads it into ``bpf_lxc`` as the per-endpoint
  ``CONFIG(native_vpc_vni)`` value (one compiled template serves all VNIs);
* the pod watcher moves a running endpoint when the key changes (see
  `Scope changes`_).

kube-ovn protects the annotation with the ValidatingAdmissionPolicy
``kube-ovn-tunnel-key-annotation``: only kube-ovn-controller may add, change
or remove it on an existing pod. Without that protection a user who can update
pods could move a pod into another VPC's scope, so it is a prerequisite for
following key changes at runtime.

kube-ovn side guarantees
========================

kube-ovn guarantees that every non-hostNetwork pod on an OVN subnet carries a
**non-zero** ``ovn.kubernetes.io/tunnel_key`` annotation by the time its
network is configured (CNI ADD):

1. **Normal pod creation flow.** The kube-ovn controller refuses to allocate
   an IP (it requeues without persisting anything) while the tunnel key of the
   subnet's VPC has not been synced from OVN SB
   (``Vpc.status.tunnelKey == 0``), and writes
   the ``tunnel_key`` annotation in the same atomic patch as
   ``ovn.kubernetes.io/allocated=true``. The kube-ovn CNI server blocks until
   the pod is allocated, and Cilium (chained after kube-ovn, the primary CNI)
   only runs once kube-ovn's CNI ADD has succeeded, so Cilium always observes
   the annotation.

2. **kube-ovn-controller restart flow.** Pods created before the VPC tunnel
   key was synced (or before this behavior existed) may keep a missing or a
   stale annotation, because the allocation path never re-patches
   already-allocated pods. On startup the kube-ovn controller's init flow
   enqueues such pods into a dedicated repair queue and the repair worker
   patches the annotation from the VPC's ``Status.TunnelKey``, retrying until
   the key is available. This is also how an upgrade from a subnet-scoped
   kube-ovn rewrites every pod from its subnet key to its VPC key.

A zero or missing annotation therefore only occurs for pods that are not in
an OVN VPC scope (hostNetwork pods, kube-ovn vlan subnets, non-OVN networks)
or for legacy pods before the backfill above has run.

Cilium side decision table
==========================

On endpoint creation and restore, Cilium reads the provider's ``tunnel_key``.
For an endpoint IP to use the plain scope, it must match the ``ip_address``
of exactly one provider. Cilium then checks that provider's annotations:

* annotation **absent** -> admit a new interface with a unique address
  match in plain scope (``VNIID = 0``). Reject an unresolved address.
  The CiliumEndpoint omits ``native-vpc.cilium.io/vni``. Remote nodes wait
  for that object before registering a plain IP. An explicit ``"0"`` on
  the CiliumEndpoint is invalid.
* annotation **empty or whitespace only** -> reject creation.
* annotation present and **valid** (``0 < VNI <= 16777215``) -> ``VNIID`` is
  set to the annotation value;
* annotation present and **0 / unparsable / out of range** -> an error is
  logged. A zero tunnel_key violates the kube-ovn guarantee (kube-ovn only
  ever writes a non-zero key), so the kube-ovn side must be investigated.

Plain addresses must be unique and must not overlap VPC subnets or node
addresses. A VPC lookup falls back to the plain ipcache on a miss. If a
VPC address is visible before its key, a newly created endpoint can publish
that address in plain scope until its VNI and identity converge. Ensure the
CNI publishes both together. An existing endpoint keeps its VNI on a missing
or malformed key, including during restore.

When ``VNIID`` resets to 0 for a hostNetwork pod, the endpoint also
loses its ``vni:io-cilium-native-vpc-vni=<vni>`` identity label: the
metadata resolver removes any
stale label and re-resolves the identity, so the endpoint fully returns to
the native scheme on all planes (identity, local ipcache registration and
``CONFIG(native_vpc_vni)`` datapath value). The resolver also removes the
legacy, semantically-wrong ``vpc:vpc=<vni>`` label during upgrade.

Scope changes
=============

kube-ovn changes the key of a running pod when the scope itself moves, most
notably on the upgrade from subnet keys to VPC keys, where every OVN pod moves
from its subnet key N to its VPC key M. Cilium follows such a change without
recreating the pod:

* **At runtime**, the pod watcher compares the ``tunnel_key`` annotation with
  the endpoint's scope on every update of the pod and moves each endpoint that
  differs: the endpoint's ``VNIID`` and its
  ``vni:io-cilium-native-vpc-vni`` identity label change together, the
  endpoint manager re-keys its (VNI, IP) references, and identity resolution
  follows. The new identity re-runs the ipcache identity sync, whose run
  removes the (N, IP) entry it wrote before and writes (M, IP), and the
  regeneration reloads ``bpf_lxc`` with ``CONFIG(native_vpc_vni) = M``. The
  CiliumEndpoint publishes the VNI of the identity it publishes (taken from
  the identity's VNI label), so other nodes move the entry together with the
  new identity and never see the new VNI paired with the old identity.
  One sync per address family does this in its own goroutine, in order, so a
  quick move away and back (N -> M -> N) cannot remove the entry it writes.
  Comparing on every update rather than on annotation changes also covers an
  endpoint that is being created: a change seen before the endpoint was
  exposed found nothing to move, and the update in which kubelet publishes the
  pod's addresses always follows, because kubelet reads them from the sandbox
  after CNI ADD returned.
* **On restore** (an agent that was down while the key changed), the endpoint
  takes the new key and its identity label before it is exposed, so the
  restored identity and everything after it are derived in the new scope. With
  a kvstore, the first identity sync also removes the key the previous agent
  wrote under the old scope instead of waiting for its lease to expire. Metadata resolution itself never
  moves an endpoint. A key that changes in the instant between restore's
  re-read and exposing the endpoint is followed on the pod's next update or
  agent restart.

Only a valid non-zero key moves an endpoint; a missing or broken annotation
never moves it into the shared plain scope. Endpoints converge within seconds
of kube-ovn rewriting their annotations. Until both peers of a connection have
moved, a lookup of one in the other's scope misses and endpoint-selecting
policy denies the traffic, so the rewrite of a VPC's pods should complete in
one go (kube-ovn rewrites all pods right after it syncs the VPC key).

Upgrade order: first enforce kube-ovn's ``kube-ovn-tunnel-key-annotation``
policy, because this release trusts the annotation of a running pod (on
Kubernetes < 1.30, which cannot install it, only if no untrusted user can
update pods); then upgrade Cilium; then upgrade kube-ovn to the release that
writes VPC keys. An older agent ignores the change on a running endpoint and
refuses N -> M on restore, so its endpoints stay in the subnet scope while new
pods get the VPC scope, and traffic between them is denied until the old pods
are recreated.

Recovery procedure
==================

If a running pod ever ends up missing its ``tunnel_key`` annotation (for
example a legacy pod created before the kube-ovn backfill existed), run the
fallback sequence:

1. **Restart kube-ovn-controller** - its init flow backfills the missing
   ``tunnel_key`` annotations on all pods of the affected subnets.
2. **Restart Cilium** - the agent re-reads the annotations on endpoint
   restore and re-flushes the resources tied to the ``tunnel_key`` + IP pair
   on all three planes:

   * **control plane**: the endpoint's ``VNIID`` is re-read from the
     annotation before the endpoint is exposed to the endpoint manager, and
     the ``vni:io-cilium-native-vpc-vni=<vni>`` identity label is
     re-injected by the metadata
     resolver, so identities are separated per VPC/VNI again;
   * **cache plane**: the local ipcache registration (identity sync) and the
     pod watcher's VNI-scoped entries are re-created from the annotation;
   * **forwarding plane**: endpoint reload rewrites the per-endpoint
     ``CONFIG(native_vpc_vni)`` load-time value in ``bpf_lxc`` (without
     recompiling a per-VNI template), and the ipcache listener repopulates the VNI-scoped
     ipcache map (``cilium_ipcache_vni``), keyed by (VNI, IP) so that
     overlapping IPs from different VPCs coexist.

Observability: the (VNI, IP) chain in Hubble
============================================

Every Hubble flow of a native-vpc endpoint carries its VNI, and every lookup
Hubble performs to enrich a flow is scoped by (VNI, IP). The chain is:

1. **VNI context of the event.** For L3/L4 events (trace/drop/policy-verdict),
   the notification carries the id of the local endpoint whose BPF program
   emitted it. The parser resolves that endpoint by id and takes its
   ``VNIID``. This is exactly the scope the datapath used: ``bpf_lxc`` resolves
   the peer of an endpoint in ``cilium_ipcache_vni`` with that endpoint's own
   ``CONFIG(native_vpc_vni)``. The VNI of a decoded overlay header is not
   used: OVN puts the logical switch's own key on the wire, which is not the
   VPC scope.
   Socket-level events (``TraceSock``) derive the same scope from their cgroup
   id through the pod's endpoint, and debug events from their endpoint id.
   For L7 events the VNI is recorded on the proxy access-log record
   (``accesslog.EndpointInfo.VNIID``) from the resolved endpoint, or from the
   unambiguous ipcache entry.

2. **Endpoint resolution.** Local endpoints are looked up with the exact
   (VNI, IP) key. A miss falls back only to the key-exact *plain* scope, which
   holds non-VPC entities (host, nodes, non-OVN pods); it never degrades to a
   bare-IP guess that could select an endpoint of another VPC.

3. **Remote peer resolution.** With a VNI context, the identity and the pod
   metadata are read from the VNI-scoped ipcache entry (``<ip>@vni:<vni>``).
   Only if that misses does the plain ipcache answer, which is correct because
   it contains exactly the non-VPC entities. Without VNI context (for example
   events emitted by the host datapath), the VNI is recovered from the peer
   identity's ``vni:io-cilium-native-vpc-vni`` label, which is VNI-distinct by
   construction.

4. **Flow fields.** ``Endpoint.vni_id`` is set on both flow endpoints for
   L3/L4 and L7 flows, but only for peers that really resolved inside that VPC
   scope: a node/world peer of a VPC endpoint keeps ``vni_id = 0``.
   ``IPCacheNotification.vni`` carries the VNI of ipcache agent events.

5. **Filtering and metrics.** Flows can be filtered by VNI without any new API
   field, either through the VNI identity label
   (``--from-label 'vni:io-cilium-native-vpc-vni=36'``) or through the CEL
   filter (``_flow.source.vni_id == uint(36)``). Hubble metrics accept ``vni``
   as a source/destination context identifier and ``source_vni`` /
   ``destination_vni`` as ``labelsContext`` values, so that metrics of two VPCs
   that share an IP or a pod name do not collapse into one series.

6. **Flow log export (deployment-configured).** The flowlog exporter trims and
   aggregates flows with user-supplied proto field paths. In native-vpc mode a
   ``fieldMask`` must include ``source.vni_id`` and ``destination.vni_id``, and
   a ``fieldAggregate`` that aggregates on IPs or pod names must include them
   too - otherwise the exporter itself merges two VPCs that share an IP. This
   is the one place where the (VNI, IP) pair depends on configuration rather
   than on agent code.

Policy and security-group semantics
===================================

Native-vpc mode injects a
``vni:io-cilium-native-vpc-vni=<vni>`` identity label (source ``vni``, key
``io-cilium-native-vpc-vni``) into every OVN endpoint's identity. The
Cilium-owned key avoids collision with a user Kubernetes label named ``vni``.
The value is the VPC's tunnel key: all subnets of one VPC share it, so
endpoints of different subnets in one VPC with otherwise equal labels share
one identity, and a security group selecting them by label works across the
subnets of the VPC. Endpoints of different VPCs never share an identity.

Generic CNP selectors keep their normal label semantics. For example,
``fromEndpoints: {team: web}`` selects every identity carrying ``team=web``;
Cilium does not silently add a VPC constraint. This is acceptable for the
current deployment requirement because kube-ovn does not provide direct
inter-VPC reachability; traffic between VPCs goes through an explicit
interconnection/gateway path and is not a direct (VNI, IP) peer lookup.

If a platform needs SG policy scoped to one VPC, its SG-to-CNP translator can
explicitly select ``io-cilium-native-vpc-vni: "<vpc tunnel key>"``. A subnet
is not a policy scope of its own; select its pods by their labels instead.
Future inter-VPC policy must explicitly model the interconnection gateway and
both endpoint-side VNI scopes.

Per-interface identity and security groups
------------------------------------------

A pod with multus attachments has one Cilium endpoint per network interface
(``eth0``, ``net1``, and so on). Their Kubernetes labels come from the same
Pod, so those labels alone cannot distinguish the interfaces. Native-vpc mode
therefore injects Cilium-owned identity labels for both the interface and the
security groups (CiliumNetworkPolicies) attached to that interface::

    interface:io-cilium-native-vpc-interface=<ifname>
    sg:las.qiniu.io/security-group-<sg-key>=true

Interface identity
~~~~~~~~~~~~~~~~~~

The source of the interface label is ``interface``, the key is
``io-cilium-native-vpc-interface``, and the value is the container-facing
interface name from ``CNI_IFNAME`` (the endpoint's
``ContainerInterfaceName``), for example ``eth0`` or ``net1``. It is neither
the host-side veth name nor the NetworkAttachmentDefinition name. Cilium
receives the value in the CNI ADD request, so it does not depend on multus'
``network-status`` annotation, which multus only writes after all delegates
return. Pod labels cannot override it: ``RemoveCiliumLabels`` strips
``io-cilium-native-vpc-interface`` from Pod labels, and the endpoint's
immutable CNI interface name always wins. Because the value is used in a
Kubernetes label selector, the interface name must be a valid Kubernetes label
value to match; secondary interfaces already must be DNS-1123 labels for their
CiliumEndpoint names.

Security group list annotation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The security group list for one interface is carried by a LAS-owned Pod
annotation whose key is ``security-groups.las.qiniu.com/<ifname>``. Its value
is a JSON array of stable security-group keys, not a native YAML/JSON array::

    metadata:
      annotations:
        security-groups.las.qiniu.com/eth0: '["sg-main"]'
        security-groups.las.qiniu.com/net1: '["sg-telecom","sg-web"]'
        security-groups.las.qiniu.com/net2: '["sg-unicom"]'

Each list element is the stable key of one security group and its corresponding
CiliumNetworkPolicy. Existing Pod/VM-level LAS security groups are represented
on the primary interface (usually ``eth0``) during the transition. The attachment's
primary or secondary role, not its CNI interface name, determines inheritance.
Cilium does not need to resolve an SG resource: it turns
each element into one identity label and the LAS translator uses the same key
when rendering the CNP. Keys are trimmed, de-duplicated and sorted before
label construction, so list order does not affect the identity. An empty list
(``[]``) explicitly attaches no SG. If the annotation is absent, only the primary
interface inherits legacy Pod labels of the form ``las.qiniu.io/security-group-<sg-key>=true``;
a secondary interface gets no SG. An annotation that is present but is not a valid JSON array of
strings is an error.

The key after ``las.qiniu.io/security-group-`` must be a stable label-safe identifier (for
example a short SG ID, a normalized CNP name, or a stable hash), at most 48
characters long. This keeps the label name portion within Kubernetes' 63-character
limit; the ``las.qiniu.io`` prefix is the qualified label-key namespace used by LAS.
A display name that is longer or contains invalid characters must be mapped to a
shorter stable key by LAS; both the annotation and the rendered CNP must use the
same key.

The annotation must be written by LAS or another trusted controller before the
Pod's CNI ADD. It must be protected from workload owners (for example with a
ValidatingAdmissionPolicy or RBAC), because it is a security-group membership
input. Cilium cannot read it from Multus ``network-status`` during CNI ADD:
multus writes that annotation only after all delegates return.

Each endpoint gets the interface label plus one SG label per entry in its
interface's list::

    interface:io-cilium-native-vpc-interface=net1
    sg:las.qiniu.io/security-group-sg-telecom=true
    sg:las.qiniu.io/security-group-sg-web=true

One label per SG is required. A single list-valued label such as
``las.qiniu.io/security-group="sg-telecom,sg-web"`` cannot be matched by ordinary CNP label
selectors, which compare the whole value and do not perform set membership.
The SG labels are identity labels even when a label whitelist is configured,
and the legacy LAS prefix is excluded from ordinary Pod label imports so that
membership is not copied to every interface. The primary-interface fallback
trusts these labels because only LAS is allowed to set, change, or remove them.

Rendering security groups as CNPs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

LAS renders one CNP per SG (or an equivalent policy set) with an
``endpointSelector`` that matches the SG identity label. For example, the SG
key ``sg-web`` renders::

    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: sg-web
      namespace: default
    spec:
      endpointSelector:
        matchLabels:
          las.qiniu.io/security-group-sg-web: "true"
      ingress:
      - fromEndpoints:
        - matchLabels:
            las.qiniu.io/security-group-sg-client: "true"
        toPorts:
        - ports:
          - port: "8080"
            protocol: TCP

The selector key without a source defaults to ``any:`` and matches the label
source ``sg``. The source can be made explicit by using
``sg:las.qiniu.io/security-group-<sg-key>``. A CNP that targets a specific NIC can additionally
include ``io-cilium-native-vpc-interface: <ifname>``; a VPC-scoped SG can
additionally include ``io-cilium-native-vpc-vni: "<vni>"``. Peer SG references
in ``fromEndpoints``/``toEndpoints`` use the peer's SG label in the same way.

If an interface is attached to multiple SGs, all of its SG labels are on the
same endpoint and every rendered CNP for those SGs selects that endpoint. The
effective policy is the union of the allow rules of all selected CNPs. An SG
with no allowed peers in a direction must render an explicit empty peer list
(``fromEndpoints: []`` or ``toEndpoints: []``) to enforce default deny; an
empty ``ingress: []`` or ``egress: []`` value in a CNP does not by itself
enable enforcement. Cilium deny rules take precedence globally, so SG
templates should either be allow-list based or define deny semantics across
multiple SG bindings explicitly.

LAS should order updates around the annotation: create or update the CNP before
adding an SG key to the Pod annotation, and remove the SG key from the Pod
annotation before deleting the CNP. A successful API write or a matching CEP
label alone does not prove enforcement: CNP import, Pod watching, identity
resolution and datapath regeneration are asynchronous. LAS must wait for the policy to be imported and
the endpoint identity update to be realized before relying on the new SG; when
removing an SG, it must wait for identity and datapath convergence before
deleting the CNP. A persistent default-deny policy is required if a zero-window
transition is needed. Cross-namespace SG references need a
CiliumClusterwideNetworkPolicy or an explicit namespace selector; Cilium adds
the CNP namespace filter by default.

Lifecycle and compatibility
~~~~~~~~~~~~~~~~~~~~~~~~~~~

* On endpoint creation, Cilium validates and parses the SG list for the
  endpoint's ``CNI_IFNAME``. A malformed list rejects endpoint creation (CNI
  ADD fails closed).
* On restore, Cilium rebuilds interface and VNI labels from endpoint state and
  removes conflicting copies from custom, information and disabled labels.
  Persisted ``sg`` labels survive until a valid Pod snapshot refreshes them.
  A malformed annotation keeps the last known SG labels and logs an error.
* On SG annotation or legacy LAS label updates, the Pod watcher evaluates
  each interface independently and resolves a
  new identity/CEP when the SG set changes. Removed SG labels are deleted, not
  moved to ``Disabled``. A malformed new annotation leaves the previous labels
  intact.
* Disabling native-vpc removes SG identity labels restored from an earlier
  run, just as it removes the interface and VNI dimensions.
* A CNP that does not mention an SG or interface label keeps its normal
  semantics and continues to select a matching Pod's endpoints. Existing CNPs
  using ordinary Pod labels therefore remain compatible. Without an SG
  annotation, only the primary interface can inherit legacy LAS membership.
* Numeric identities are de-duplicated by the complete label set. An endpoint
  with multiple SGs has one identity containing all its SG labels, not one
  identity per SG. The identity dimensions are
  ``(Pod labels, VNI, interface name, sorted SG set)``. A single-interface Pod
  without SG bindings has no steady-state identity growth; multi-interface
  Pods add one identity per distinct interface name, and changing an SG set
  creates a new identity for that interface.
* Older agents do not inject the interface or SG labels. Existing CNPs remain
  compatible, but CNPs selecting SG labels only match endpoints on upgraded
  agents. Upgrade all agents before enabling SG-based CNPs.
* ``fromCIDR``/``toCIDR`` remain plain-IP prefixes in native-vpc mode and
  cannot distinguish overlapping VPC addresses. In-cluster SG/NP references
  should use the SG identity labels; CIDR rules are subject to the same
  native-vpc CIDR boundary described below.

Cilium native identity alignment
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The interface, VNI and security group dimensions are ordinary Cilium
identity labels. The implementation does not introduce a new identity type,
separate policy cache or custom datapath enforcement path: an endpoint still
has one ``SecurityIdentity`` computed from its complete label set, and CNPs
still match that identity through the native selector cache and policy map.

* The identity key is the sorted complete label set::

    (Pod labels, VNI, interface name, sorted SG set)

  Two endpoints with the same complete set share one numeric identity; two
  NICs of one Pod differ by their interface label, and one NIC with multiple
  SGs remains one identity carrying multiple SG labels.
* CNP ``endpointSelector``, ``fromEndpoints`` and ``toEndpoints`` use native
  label selectors on the injected interface and SG labels. Multiple SG CNPs
  selecting one endpoint compose through the existing allow-union and
  deny-precedence rules.
* When the SG set changes, Cilium replaces only the SG source labels and runs
  the normal identity resolution, ipcache/CEP synchronization and endpoint
  regeneration flow.

The Security Group itself remains a LAS control-plane concept. LAS writes the
per-interface SG list into the Pod annotation and renders one CNP per SG;
Cilium only turns the annotation into native identity labels and enforces the
resulting CNPs. This keeps the data plane and policy semantics aligned with
Cilium's native endpoint identity design.

CIDR/FQDN boundary
------------------

``fromCIDR`` / ``toCIDR`` and the FQDN identity-to-prefix table use plain IP
prefixes rather than (VNI, IP) keys. They cannot precisely distinguish the
same prefix/IP in two VPCs. This is not required by the current
feature (there is no direct inter-VPC communication); endpoint/SG membership
inside the cluster should use VNI-distinct endpoint identities. If direct
cross-VPC or VNI-aware CIDR/FQDN policy is added later, the CIDR/FQDN identity
and DNS-policy protocols must be extended to carry VNI; a /32 workaround must
not be used.

Identity resolution chain: consumer checklist
=============================================

The core invariant of native-vpc mode is:

  **Every consumer that maps an IP to an identity/metadata must query with the
  key (VNI, IP) - never with the bare IP alone** - because the same IP can
  exist in multiple VPCs.

Use the following table when reviewing any change that touches the identity
resolution chain; every new consumer (or new lookup path in an existing
consumer) must be added to it and marked VNI-aware. The four review questions
per consumer: (1) write key carries VNI? (2) read key carries VNI? (3) delete
uses the same key as write? (4) plain fallback can hit a foreign-VPC same-IP
entry?

Writers (key construction)
--------------------------

+--------------------------------------+-----------+-------------------------------------------+
| Consumer                             | VNI-aware | Notes                                     |
+======================================+===========+===========================================+
| endpoint create (parseVNIFromPod)    | yes       | reads tunnel_key into ``VNIID``           |
+--------------------------------------+-----------+-------------------------------------------+
| pod watcher register                 | yes       | ``ip@vni:N`` key                          |
+--------------------------------------+-----------+-------------------------------------------+
| pod watcher delete                   | yes       | key from the current annotation VNI       |
+--------------------------------------+-----------+-------------------------------------------+
| pod watcher old-IP delete            | yes*      | uses the NEW pod's VNI (VNI immutable     |
|                                      |           | per kube-ovn, so old==new in practice)    |
+--------------------------------------+-----------+-------------------------------------------+
| CiliumEndpoint watcher register      | yes       | ``ip@vni:N`` key; plain key for a CEP     |
|                                      |           | without the annotation (vlan subnet)      |
+--------------------------------------+-----------+-------------------------------------------+
| CEP VNI annotation (write)           | yes       | ``native-vpc.cilium.io/vni`` written at   |
|                                      |           | CEP create and backfilled by an escaped   |
|                                      |           | JSON-Patch (RFC 6901) on existing CEPs;   |
|                                      |           | absent (removed) for a vlan subnet        |
+--------------------------------------+-----------+-------------------------------------------+
| CEP informer transform               | yes       | keeps *only* that annotation; dropping    |
|                                      |           | it would leave every remote endpoint      |
|                                      |           | without a VNI (CES is rejected at start)  |
+--------------------------------------+-----------+-------------------------------------------+
| CiliumEndpoint watcher old-IP delete | yes       | uses the OLD CEP's VNI                    |
+--------------------------------------+-----------+-------------------------------------------+
| CiliumEndpoint watcher delete        | yes       | key from the deleted CEP's VNI            |
+--------------------------------------+-----------+-------------------------------------------+
| local identity sync (upsertLocal)    | yes       | ``ip@vni:N`` for VPC endpoints, plain IP  |
|                                      |           | for endpoints with VNI 0                  |
+--------------------------------------+-----------+-------------------------------------------+
| kvstore identity sync (Upsert)       | yes       | ``IPIdentityPair.Vni`` + scoped key       |
+--------------------------------------+-----------+-------------------------------------------+
| kvstore watcher (OnUpdate/OnDelete)  | yes       | key rebuilt from ``pair.Vni``             |
+--------------------------------------+-----------+-------------------------------------------+
| ipcache BPF listener                 | yes       | routes to cilium_ipcache_vni by Vni       |
+--------------------------------------+-----------+-------------------------------------------+
| node/policy/apiserver UpsertMetadata | n/a       | node IPs, CIDRs, kube-apiserver (non-VPC  |
+--------------------------------------+-----------+-------------------------------------------+
| local identity restorer (dump)       | n/a*      | dumps only the plain map; VNI entries     |
|                                      |           | are rebuilt by the endpoint identity sync |
+--------------------------------------+-----------+-------------------------------------------+

Readers (lookup)
-----------------

+---------------------------------------+-----------+-------------------------------------------+
| Consumer                              | VNI-aware | Notes                                     |
+=======================================+===========+===========================================+
| datapath egress (bpf_lxc from_lxc)    | yes       | VNI map first, plain fallback             |
+---------------------------------------+-----------+-------------------------------------------+
| datapath ingress (bpf_lxc tail_*)     | yes       | VNI map first, plain fallback             |
+---------------------------------------+-----------+-------------------------------------------+
| datapath bpf_host                     | deploy    | plain lookups; must not be on the         |
|                                       |           | VNI-scoped pod data path (kube-ovn owns   |
|                                       |           | the host datapath)                        |
+---------------------------------------+-----------+-------------------------------------------+
| datapath bpf_overlay                  | deploy    | plain lookups; only if Cilium tunneling   |
|                                       |           | is enabled (native-vpc uses kube-ovn      |
|                                       |           | Geneve, whose wire VNI is the logical     |
|                                       |           | switch key, not the VPC scope)            |
+---------------------------------------+-----------+-------------------------------------------+
| policy computation (CIDR shadow)      | yes       | shadow checks use ``KeyWithVNI``          |
+---------------------------------------+-----------+-------------------------------------------+
| fromEndpoints/toEndpoints selectors   | yes       | identities carry the internal VNI label;  |
|                                       |           | selectors keep normal label semantics     |
+---------------------------------------+-----------+-------------------------------------------+
| endpointmanager index (writer)        | yes       | ``vni-ipv4/6:<vni>:<ip>`` aux keys;       |
|                                       |           | native-vpc endpoints are *not* under the  |
|                                       |           | bare ``ipv4:/ipv6:`` keys                 |
+---------------------------------------+-----------+-------------------------------------------+
| endpointmanager LookupIP* (readers:   | yes*      | bare-IP lookups fall back to the per-IP   |
| DNS proxy source EP, Hubble local,    |           | VNI key index when exactly one VNI uses   |
| L7 accesslog, fqdn service, ipam API) |           | the IP on the node; overlapping IPs stay  |
|                                       |           | a deliberate miss (fail closed)           |
+---------------------------------------+-----------+-------------------------------------------+
| DNS proxy restored endpoints          | yes*      | per-IP *list* of restored endpoints; the  |
| (restart window)                      |           | bare-IP fallback resolves only when the   |
|                                       |           | list has exactly one entry, so restored   |
|                                       |           | DNS rules never leak across VNIs          |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble VNI context (L3/L4)            | yes       | the emitting endpoint's VNI is read from  |
|                                       |           | the event's endpoint id, exactly like     |
|                                       |           | bpf_lxc uses CONFIG(native_vpc_vni)       |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble local endpoint                 | yes       | exact (VNI, IP) lookup; falls back only   |
|                                       |           | to the key-exact plain scope for non-VPC  |
|                                       |           | peers, never to a bare-IP guess           |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble remote endpoint                | yes       | key-exact (VNI, IP) ipcache identity +    |
|                                       |           | metadata when the flow has VNI context;   |
|                                       |           | otherwise VNI from the identity label     |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble sock parser (socketLB)         | yes       | VNI from the exact cgroup -> pod ->       |
|                                       |           | endpoint context of the event             |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble debug events                   | yes       | endpoint resolved by id, VNI reported     |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble policy correlation             | yes       | keyed by endpoint id + remote identity,   |
|                                       |           | both VNI-exact (never by IP)              |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble DNS names (SourceNames)        | yes       | per-endpoint DNS cache, keyed by the      |
|                                       |           | resolved endpoint id                      |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble flowlog export                 | deploy    | ``fieldMask``/``fieldAggregate`` must     |
|                                       |           | include ``source.vni_id`` and             |
|                                       |           | ``destination.vni_id``                    |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble service enrichment             | n/a       | service VIPs are cluster-scoped, not in   |
|                                       |           | the VPC address space                     |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble metrics context                | yes       | ``vni`` context identifier and            |
|                                       |           | ``source_vni``/``destination_vni``        |
|                                       |           | labelsContext values                      |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble flow filters                   | yes       | ``vni_id`` is filterable via the CEL      |
|                                       |           | filter and via the VNI identity label     |
+---------------------------------------+-----------+-------------------------------------------+
| L7 proxy accesslog (epinfo)           | yes       | records the endpoint's VNI on the log     |
|                                       |           | record (endpoint VNI, else the            |
|                                       |           | unambiguous ipcache entry's VNI)          |
+---------------------------------------+-----------+-------------------------------------------+
| Hubble L7 parser (DNS/HTTP flows)     | yes       | resolves pod metadata/workload with the   |
|                                       |           | recorded (VNI, IP) and sets ``vni_id``    |
|                                       |           | on both flow endpoints                    |
+---------------------------------------+-----------+-------------------------------------------+
| ipam API delete ("IP in use")         | yes       | VNI-agnostic in-use check (fails open on  |
|                                       |           | overlap on purpose: it is a guard, not    |
|                                       |           | an identity lookup)                       |
+---------------------------------------+-----------+-------------------------------------------+
| DNS proxy (fqdn)                      | yes       | same unambiguous bare-IP resolution       |
+---------------------------------------+-----------+-------------------------------------------+
| monitor events (IPCacheNotification)  | yes       | carries the VNI (agent JSON + hubble      |
|                                       |           | flowpb field 9)                           |
+---------------------------------------+-----------+-------------------------------------------+
| cilium-dbg bpf ipcache list           | yes       | dumps both the plain and VNI-scoped maps  |
+---------------------------------------+-----------+-------------------------------------------+
| ipcache API / list handler            | yes       | IPListEntry carries ``vniID``             |
+---------------------------------------+-----------+-------------------------------------------+
| envoy NPHDS (L7)                      | yes       | host lists are organized per identity     |
|                                       |           | (VNI-distinct); envoy matches by the      |
|                                       |           | packet's identity, not by bare IP         |
+---------------------------------------+-----------+-------------------------------------------+
| WireGuard agent                       | yes       | only consumes hostIP (peer routing) and   |
|                                       |           | bare-IP AllowedIPs (idempotent)           |
+---------------------------------------+-----------+-------------------------------------------+
| FQDN identity-to-IP table (service)   | no*       | bare prefixes; overlapping IPs appear     |
|                                       |           | under every VNI identity; fix requires    |
|                                       |           | the DNS-client protocol to carry VNI      |
+---------------------------------------+-----------+-------------------------------------------+
| ipcache metadata machinery            | n/a       | node/CIDR prefixes (non-VPC)              |
+---------------------------------------+-----------+-------------------------------------------+
| clustermesh kvstoremesh reflector     | deploy    | VNI-scoped keys are reflected to remote   |
|                                       |           | clusters; native-vpc must NOT be combined |
|                                       |           | with clustermesh (VPC != ClusterMesh)     |
+---------------------------------------+-----------+-------------------------------------------+
| ipsec datapath                        | deploy    | kube-ovn underlay does not use Cilium     |
|                                       |           | ipsec; not a supported combination        |
+---------------------------------------+-----------+-------------------------------------------+

``yes*`` / ``no*`` mark items that are correct or acceptable under the
kube-ovn guarantee (annotation/VNI immutable per pod), or that are mitigated
by a VNI-distinct identity elsewhere in the flow. ``deploy`` items must be
verified per deployment: bpf_host/bpf_overlay must not sit on the VNI-scoped
pod packet path (kube-ovn owns the host-side and tunnel-side datapath; Cilium's
per-endpoint bpf_lxc and the VNI-scoped ipcache are authoritative for pod
identity).

Non-VPC entities (node IPs, host, world, service/CIDR prefixes) stay in the
plain ipcache and are resolved by the plain fallback of the lookups above; they must
never be queried through the VNI-scoped maps.

Multus attached networks (NAD)
==============================

A pod can have a second kube-ovn interface through a multus
NetworkAttachmentDefinition (``net1``, in a different VPC than ``eth0``).
Cilium does not model multi-interface pods: ``net1`` is simply *another chained
CNI ADD*, and gets its own endpoint, its own identity and its own
``bpf_lxc``. Policy therefore applies to it the same way it does to ``eth0`` -
which is the point, since traffic entering through an EIP / VPC NAT gateway
reaches the pod on the attached interface and never passes the primary one.
A CNP selecting only Pod labels still applies to all interfaces of the Pod;
per-interface security groups add the interface and SG identity labels
described in `Per-interface identity and security groups`_.

Each interface (``eth0``, ``net1``, ``net2``, and so on) independently uses
its subnet's scope. A VPC endpoint publishes its non-zero VNI in the
``native-vpc.cilium.io/vni`` annotation on its CiliumEndpoint. A kube-ovn
vlan endpoint uses the plain ipcache and omits the annotation. An explicit
``"0"`` is invalid. The same pod can mix both modes in any order.

Deployment: the NAD's ``spec.config`` must be a *conflist* that chains
``cilium-cni`` behind ``kube-ovn``, exactly as the cluster's primary CNI
configuration does, and the Cilium plugin of a NAD must declare
``"secondary-interface": true``. multus then invokes Cilium once per attachment
with ``CNI_IFNAME=net1``.

The declaration is what separates an attachment from the pod's default
network; the interface name is not. ``CNI_IFNAME`` is chosen by the caller - a
runtime may call the default network something other than ``eth0``, and a NAD
may request any name - so deriving the role from it would reclassify such a
default network as an attachment and silently strip its legacy identifiers,
rename its CiliumEndpoint and ignore its ``cni.cilium.io/mac-address``
annotation. An attachment's interface name must also be a DNS-1123 label,
because the CiliumEndpoint is named ``<pod>.7.<ifname>``; a legal Linux name such
as ``vpc_0`` is rejected at CNI ADD instead of failing every later CEP write.

The pod's *primary* network must be chained too, and with multus installed
that is a second place to configure: the runtime calls multus, so eth0 is set
up by multus' **default delegate**, not by the conflist file Cilium installs.
A multus running with ``--multus-conf-file=auto`` adopts the alphabetically
first configuration in ``/etc/cni/net.d`` (ignoring its own ``00-multus.conf``)
as that delegate, which is the plain kube-ovn one. Name the chained conflist
explicitly with ``--multus-master-cni-file-name``, or set ``clusterNetwork``;
otherwise the primary interface silently bypasses Cilium: no error is
reported, the pod simply has no endpoint and no policy on eth0.

What makes an attachment different from the primary interface:

* **Per-provider annotations.** kube-ovn allocates each interface from its own
  OVN subnet and writes the per-provider annotations
  ``<nad-name>.<nad-namespace>.ovn.kubernetes.io/{ip_address,tunnel_key}``.
  Only an attachment's key is built from that template; the primary network's
  key stays the configured ``--native-vpc-vni-annotation``, which is what that
  flag is for. Cilium selects the provider by
  the endpoint's **address**, not by the interface name: multus writes the
  ``k8s.v1.cni.cncf.io/network-status`` annotation only after every delegate
  has returned, so the name is not readable while Cilium runs inside the
  delegate chain, whereas kube-ovn writes ``ip_address`` and ``tunnel_key``
  before its own CNI ADD returns for VPC subnets. A matched attachment
  without a key uses plain scope. A malformed key is rejected. If two interfaces of one pod
  were allocated the *same* address in different VPCs, no signal is left to
  tell them apart and the endpoint is rejected as well, rather than put in
  whichever VPC the annotation map happened to yield first.
* **Identifiers.** An attachment shares the container ID and the pod name with
  the primary endpoint, so a declared attachment is created with
  ``disable-legacy-identifiers``: it is addressed by its CNI attachment ID
  (``<container-id>:net1``) and its CiliumEndpoint is named ``<pod>.7.net1``.
  The primary endpoint keeps the legacy identifiers, so existing deployments
  are unaffected. The separator is ``.7.``: a CiliumEndpoint name is validated
  with the very same function as a pod name, so no separator can put the name
  out of a pod's reach. ``.7.`` only makes a collision less likely under
  common naming; it does not rule out a generated pod name (a DaemonSet
  ``app.7.net1`` creates pods ``app.7.net1-<random>``, which is the
  CiliumEndpoint name of pod ``app`` with an interface ``net1-<random>``).
  Because that CEP name is one another pod can carry,
  an existing CiliumEndpoint is only adopted when its owner reference names
  this endpoint's pod - in both directions, and by owner *name*, so that a pod
  recreated under the same name still adopts its own object. The label sync
  asserts the same object with a JSON-Patch test on its UID, so an endpoint
  that never published a CiliumEndpoint cannot write to another pod's.
* **Policy identity.** Every endpoint with a CNI interface name carries
  ``interface:io-cilium-native-vpc-interface=<CNI_IFNAME>``. This lets a CNP
  select ``net1`` independently of ``eth0`` and the other attachments, while a
  CNP without that key keeps selecting every interface of the Pod.
* **Cache plane.** ``pod.Status.PodIPs`` carries the primary network's
  addresses only, so the pod watcher consults the endpoint that holds *those*
  addresses. An attachment's address reaches other nodes through its own
  CiliumEndpoint, which carries the VNI annotation.

Known limits:

* CNI DEL deletes every endpoint of the container, not only the attachment
  being removed. Pods are torn down as a whole today (multus deletes its
  delegates in reverse order, so the attachment's DEL takes the primary
  endpoint with it and the primary's own DEL is a no-op); detaching an
  interface from a running pod would need a delete by CNI attachment ID.
* A VLAN attachment needs only its provider's ``ip_address`` for plain
  scope. An address that kube-ovn did not allocate, such as one from an
  unrelated macvlan plugin, cannot use this fallback.
* The conntrack/NAT plane is unchanged: its key carries no VNI (see
  `Conntrack and NAT plane`_), and an attachment's endpoint shares the
  node-wide conntrack and NAT maps like any other endpoint. Cilium has no
  per-endpoint connection limit.
* A pod named exactly ``<other-pod>.7.<ifname>`` collides with the
  CiliumEndpoint name an attachment would use. Whichever of the two created
  the object keeps it; the other keeps its endpoint and its policy but cannot
  publish a CiliumEndpoint, so other nodes do not learn its identity until the
  name is free. Renaming either workload resolves it.
* An attachment's interface name must be a DNS-1123 label and short enough
  that ``<pod>.7.<ifname>`` stays within 253 characters, since that is a
  Kubernetes object name. CNI ADD fails otherwise.

Requirements
============

* kube-ovn with the tunnel_key backfill support (see the kube-ovn side
  guarantees above).
* **All Cilium agents must be upgraded before native-vpc is enabled.** The
  kvstore IP identity format is a stable API: native-vpc adds
  ``IPIdentityPair.Vni`` and scopes physical keys as ``<ip>@vni:<N>``. An
  older agent that does not understand ``Vni`` computes a bare-IP
  ``GetKeyName`` and rejects the scoped key during ``Unmarshal`` ("IP address
  does not match key"). Mixed-version native-vpc operation is unsupported.
  Clustermesh peers must not consume this VPC-scoped address space (VPC is not
  ClusterMesh; see the consumer checklist).
* The following features are **rejected at agent startup** in native-vpc mode,
  because their state is keyed by the bare IP and would silently mix two VPCs:
  kube-proxy replacement, socket LB (``--bpf-lb-sock``), the egress gateway,
  BPF masquerade, IPsec and WireGuard. Service load balancing is left to
  kube-proxy or kube-ovn, and kube-ovn performs SNAT.
* CiliumEndpoint CRD mode is required and **CiliumEndpointSlice must stay
  disabled** (``--enable-cilium-endpoint-slice=false``, the default). A CES
  packs endpoints as ``CoreCiliumEndpoint``, which carries no object metadata
  and therefore cannot transport the per-endpoint VNI annotation; the agent
  refuses to start with both enabled instead of silently registering remote
  endpoints without a VNI.
* Cilium must run as a **chained** CNI plugin behind kube-ovn (the primary
  CNI): ``--cni-chaining-mode=generic-veth`` with
  ``--cni-chaining-target`` pointing at the kube-ovn network, so that the
  kube-ovn CNI ADD (which blocks until the pod is allocated and annotated)
  completes before Cilium creates the endpoint.
* Cilium must use ``--routing-mode=native``. kube-ovn owns the host-side and
  Geneve tunnel datapath; Cilium tunneling/bpf_overlay performs plain-IP
  lookups and is rejected by native-vpc startup validation.
* Enable native-vpc mode and configure the annotation key:

  .. code-block:: shell-session

      $ helm upgrade cilium cilium/cilium --namespace kube-system \
          --set nativeVPC.enabled=true \
          --set nativeVPC.vniAnnotation="ovn.kubernetes.io/tunnel_key"

  or via agent flags ``--enable-native-vpc`` and
  ``--native-vpc-vni-annotation``. ``nativeVPC.enabled`` requires
  ``nativeVPC.vniAnnotation`` to be non-empty (the agent fails to start
  otherwise).

Plane-by-plane verification
===========================

The consumer checklist above is organized by data structure. This section is
the *process* view used to sign off the feature: the four planes are audited
one by one, every file that reads or writes an IP-keyed structure in that plane
is enumerated, and each item is answered with the same four questions.

The ten planes
--------------

The narrative in this document uses four planes (control, cache, forwarding,
observability) because those are the ones that had to be *changed* to carry the
VNI. A complete review needs six more, which are covered by their own sections
below:

+-----------------------------+------------------------------------------------+
| Plane                       | (VNI, IP) status                               |
+=============================+================================================+
| control                     | VNI-scoped                                     |
+-----------------------------+------------------------------------------------+
| cache                       | VNI-scoped                                     |
+-----------------------------+------------------------------------------------+
| forwarding                  | VNI-scoped (cilium_lxc is not authoritative)   |
+-----------------------------+------------------------------------------------+
| observability               | VNI-scoped                                     |
+-----------------------------+------------------------------------------------+
| policy                      | VNI-scoped through identities; CIDR/FQDN and   |
|                             | the L7 proxy are boundaries                    |
+-----------------------------+------------------------------------------------+
| conntrack / NAT             | **not** VNI-scoped: known limitation, detected |
|                             | and reported at runtime                        |
+-----------------------------+------------------------------------------------+
| service / load balancing    | not VNI-scoped: rejected at startup            |
+-----------------------------+------------------------------------------------+
| encryption / egress gateway | not VNI-scoped: rejected at startup            |
| / masquerade                |                                                |
+-----------------------------+------------------------------------------------+
| lifecycle (upgrade, repair) | procedural, see Recovery procedure             |
+-----------------------------+------------------------------------------------+
| assembly (hive graph)       | verified by TestAgentCell + compile-time       |
|                             | assertions on the optional interfaces          |
+-----------------------------+------------------------------------------------+

Ordered sign-off
----------------

The planes are reviewed in data-flow order. Each one is signed off on three
axes: **completeness** (every read/write site of the plane is covered),
**correctness** (keys match, unsafe fallbacks fail closed) and
**compatibility** (non-native-vpc deployments are unaffected, and upgrades /
restarts converge).

+----+----------------------+---------------------------------------------------+
| No | Plane                | Sign-off                                          |
+====+======================+===================================================+
| 1  | control              | a matched IP without a key starts in plain scope; |
|    |                      | restore keeps the last VNI on a missing key;      |
|    |                      | compatible (VNIID is                              |
|    |                      | serialized, so a restart converges even without   |
|    |                      | the pod store; inert when the mode is off)        |
+----+----------------------+---------------------------------------------------+
| 2  | cache                | complete; correct (write/delete symmetry and      |
|    |                      | per-IP index proven by test); compatible (a zero  |
|    |                      | VNI produces byte-identical keys and no index)    |
+----+----------------------+---------------------------------------------------+
| 3  | forwarding           | complete; correct (VNI map first, plain fallback  |
|    |                      | for non-VPC, endpoint-map fast path skipped);     |
|    |                      | compatible (the VNI map is pruned from the        |
|    |                      | program by the loader's reachability analysis     |
|    |                      | when native_vpc_vni == 0, so non-native-vpc nodes |
|    |                      | never even create it; map flags match the C side) |
+----+----------------------+---------------------------------------------------+
| 4  | policy               | complete for identity-based selection; correct    |
|    |                      | (the identity key includes the VNI label, proven  |
|    |                      | by test); boundaries: CIDR/FQDN prefixes and the  |
|    |                      | host-namespace L7 proxy                           |
+----+----------------------+---------------------------------------------------+
| 5  | conntrack / NAT      | **incomplete by design** (the CT key has no VNI); |
|    |                      | mitigated by scheduling; the precondition is      |
|    |                      | exported as ``cilium_native_vpc_overlapping_ips``;|
|    |                      | NAT is inert because its features are rejected    |
+----+----------------------+---------------------------------------------------+
| 6  | service / LB         | rejected at startup (test-covered both ways) and  |
|    |                      | the datapath skips service translation for VPC    |
|    |                      | endpoints, since ClusterIP is programmed even     |
|    |                      | with kube-proxy replacement disabled              |
+----+----------------------+---------------------------------------------------+
| 7  | encryption / egress  | rejected at startup (test-covered both ways)      |
|    | gateway / masquerade |                                                   |
+----+----------------------+---------------------------------------------------+
| 8  | observability        | complete; correct (every enrichment lookup is     |
|    |                      | (VNI, IP)- or id-keyed); compatible (the extra    |
|    |                      | endpoint lookup is skipped when the mode is off)  |
+----+----------------------+---------------------------------------------------+
| 9  | lifecycle            | restart converges (serialized VNI + annotation    |
|    |                      | re-read + CEP backfill); upgrade requires all     |
|    |                      | agents first; downgrade ignores the annotation    |
+----+----------------------+---------------------------------------------------+
| 10 | assembly (hive)      | TestAgentCell + compile-time assertions on the    |
|    |                      | optional interfaces                               |
+----+----------------------+---------------------------------------------------+

Method
------

For every item in a plane:

1. **Write key** - does the writer include the VNI in the key?
2. **Read key** - does the reader include the VNI in the key?
3. **Delete key** - is the delete key identical to the write key (no leak, no
   deletion of a foreign VPC's entry)?
4. **Fallback** - can a plain/bare-IP fallback path return an entry that
   belongs to a different VPC? If yes it must fail closed instead.

Plus, per plane, the boundary cases: VNI absent (0), VNI invalid or out of
range (> 16777215), VNI unavailable at the moment of the decision (pod store
down), agent restart, and mixed VPC/non-VPC entities.

Control plane
-------------

Scope: turning the ``tunnel_key`` annotation into an endpoint property, an
identity label, a CiliumEndpoint annotation, and endpoint-manager identifiers.

+-----------------------------------------------+--------------------------------------------------+
| File                                          | Result                                           |
+===============================================+==================================================+
| ``pkg/annotation/k8s.go``                     | annotation keys (pod ``tunnel_key`` is           |
|                                               | configurable, CEP ``native-vpc.cilium.io/vni``   |
|                                               | is fixed)                                        |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpoint/api/endpoint_api_manager.go``  | reads the annotation before conflict detection;  |
|                                               | rejects empty/0/unparsable/out-of-range;         |
|                                               | conflict detection keyed by (VNI, IP);           |
|                                               | ``requireVNI`` fails closed when the pod         |
|                                               | metadata is unavailable                          |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpoint/endpoint.go``                  | ``VNIID``, ``SyncVNIFromPodAnnotation`` decision |
|                                               | table, VNI/interface/SG identity labels          |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/nativevpc/securitygroups.go``           | parses per-interface SG list annotation and      |
|                                               | builds one identity label per SG                 |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpoint/identifiers.go``,              | ``vni-ipv4/6:<vni>:<ip>`` identifiers, mutually  |
| ``pkg/endpoint/id/id.go``                     | exclusive with the bare ``ipv4:/ipv6:`` ones     |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpoint/restore.go``,                  | VNI re-read from the annotation and interface    |
| ``daemon/cmd/endpoint_restore.go``            | label restored before the endpoint is exposed    |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpointmanager/manager.go``            | aux identifier index + per-IP VNI index for the  |
|                                               | explicit bare-IP fallback; compile-time          |
|                                               | assertion that the VNI lookups are implemented   |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/endpointmanager/endpointsynchronizer``  | writes the CEP VNI annotation at create and      |
|                                               | backfills it with an RFC 6901 escaped patch      |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/k8s/factory_functions.go``              | CEP informer transform keeps the VNI annotation  |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/k8s/watchers/{pod,cilium_endpoint}.go`` | VNI ipcache and Pod SG reconciliation            |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/labels``, ``pkg/labelsfilter``,         | VNI, interface, and SG identity labels are       |
| ``pkg/identity``                              | mandatory and cannot be filtered out             |
+-----------------------------------------------+--------------------------------------------------+
| ``pkg/option/config.go``                      | startup validation: annotation key required,     |
|                                               | native routing required, CES rejected            |
+-----------------------------------------------+--------------------------------------------------+

Seams
~~~~~

*Upstream* (kube-ovn -> Cilium): the ``tunnel_key`` annotation is read by three
different planes - endpoint creation and restore (control), the pod watcher
(cache) and, through them, the datapath and observability planes. They now
share **one** decision table, ``pkg/nativevpc.VNIFromPod``, so a value cannot be
accepted by one reader and rejected by another. Before, the pod watcher used
its own parser without a range check, so an out-of-range ``tunnel_key`` would
register a VPC-scoped ipcache entry under a VNI that no endpoint had.

The API/CNI endpoint-creation request also carries a ``vni-id`` field. It is
untrusted: the value is only accepted if it matches the annotation, so it can
neither invent a VPC scope nor satisfy the mandatory-VNI gate when the
annotation could not be read.

*Downstream* (control -> cache/forwarding/observability): a VNI change is
propagated by replacing state, never by mutating it in place:

* the identity-sync controller records the VNI whose key it wrote: when its
  parameters change to another VNI, its next run deletes that key
  (``<ip>@vni:N``) before writing the new one, and its ``StopFunc`` deletes
  the key it wrote last, instead of leaking it. With a kvstore, a failed
  deletion holds the new key back until a retry succeeds;
* the endpoint-manager references are replaced from a snapshot of the
  previously registered identifiers;
* the CiliumEndpoint annotation carries the VNI to the cache plane of the other
  nodes.

Defects found and fixed during this audit: the CEP informer transform dropped
the annotation (remote endpoints silently lost their VNI); the CEP backfill
patch used an unescaped JSON Pointer (the whole patch, including the status
update, failed); endpoint creation fell back to the plain-IP scheme when the
pod metadata was unavailable instead of failing closed; endpoint restore
*downgraded* a VPC endpoint to the plain scheme when the annotation was
transiently missing; the three annotation parsers disagreed on validity; the
API-supplied ``vni-id`` bypassed the "annotation is the single source of truth"
invariant.

Cache plane
-----------

Scope: the userspace ipcache, the endpoint-manager indexes and the kvstore
representation.

+----------------------------------------------+--------------------------------------------------+
| File                                         | Result                                           |
+==============================================+==================================================+
| ``pkg/ipcache/ipcache.go``                   | ``<ip>@vni:<vni>`` keys, per-IP VNI index,       |
|                                              | key-exact lookups, unambiguous fallback,         |
|                                              | shadowing checks keyed by (VNI, prefix)          |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/ipcache.go`` (dump)            | full dump strips the VNI suffix and carries the  |
|                                              | VNI in the identity; never panics on a key       |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/ipcache.go`` (raw-key readers) | ``LookupByIdentity`` (DNS rule restoration) and  |
|                                              | ``LookupByHostRLocked`` (WireGuard) return plain |
|                                              | addresses, never internal keys                   |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/metadata.go``                  | metadata layer is keyed by ``PrefixCluster`` and |
|                                              | only holds non-VPC prefixes (nodes, CIDRs,       |
|                                              | kube-apiserver); VNI keys never reach it         |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/kvstore.go``                   | ``IPIdentityPair.Vni`` + scoped physical key     |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/restore``                      | dumps only the plain map; VNI entries are        |
|                                              | rebuilt by the endpoint identity sync            |
+----------------------------------------------+--------------------------------------------------+
| ``pkg/fqdn/dnsproxy/proxy.go``               | restored endpoints are a per-IP list; resolves   |
|                                              | only when a single endpoint uses the IP          |
+----------------------------------------------+--------------------------------------------------+

Defects found and fixed during this audit: the full ipcache dump panicked on
VNI keys (``MustParseAddrCluster``), which crashed the agent on ``cilium-dbg ip
list`` / any listener registration; two readers returned raw ``<ip>@vni:<vni>``
strings to consumers that parse them as addresses (DNS rule restoration lost
every VPC IP, WireGuard could append a zero-value prefix).

Named ports remain a cluster-wide aggregate (as they are across namespaces
today); this is unchanged by native-vpc.

Forwarding plane
----------------

Scope: BPF maps and programs.

Not writing VPC endpoints into the endpoint map also settles the bare-address
lookups elsewhere in the datapath. ``bpf_host`` and ``bpf_overlay`` look an
address up in that map to deliver it locally, with no scope to offer; whether
they are on the path at all depends on the deployment (``devices`` and whether
Cilium's own tunnel is in use). The question no longer has to be answered per
deployment: the map holds no VPC endpoint, so those lookups cannot find one and
fall through to the stack, which is where kube-ovn expects the traffic. The
identity lookups on the same paths read the unscoped ipcache, which holds no
VPC address either, so they resolve to the world identity rather than to
another VPC's pod.

The endpoint map (``cilium_lxc``) is the one place where the address is the
whole key, with no room for a scope. Endpoints in a VPC therefore have no entry
in it: three pods sharing an address would be one entry, so it could only ever
answer for whichever of them regenerated last, and the CNI DEL of that one would
take the entry away from the two still running. The datapath agrees - bpf_lxc
takes the local-delivery fast path only when its compiled VNI is zero - so
nothing is lost by leaving the map to the endpoints that a bare address does
identify. The host entries it also holds are node-scoped and unaffected.

+--------------------------------------+--------------------------------------------------+
| File                                 | Result                                           |
+======================================+==================================================+
| ``bpf/lib/eps.h``,                   | ``cilium_ipcache_vni`` LPM keyed by (VNI, IP),   |
| ``pkg/maps/ipcache/ipcache.go``      | layout pinned by a Go/C size test                |
+--------------------------------------+--------------------------------------------------+
| ``bpf/bpf_lxc.c``                    | egress and ingress resolve the peer in the VNI   |
|                                      | map first; the endpoint-map fast path is skipped |
|                                      | when the endpoint has a VNI                      |
+--------------------------------------+--------------------------------------------------+
| ``bpf/include/bpf/config/lxc.h``,    | per-endpoint load-time ``native_vpc_vni``; one   |
| ``pkg/datapath/{config,loader}``     | template serves all VNIs, endpoint hash includes |
|                                      | the VNI                                          |
+--------------------------------------+--------------------------------------------------+
| ``pkg/datapath/ipcache/listener.go`` | routes upserts/deletes to the VNI map by         |
|                                      | ``Identity.Vni``; same key for both              |
+--------------------------------------+--------------------------------------------------+
| ``pkg/ipcache/cell/cell.go``         | the VNI map is recreated at startup in           |
|                                      | native-vpc mode and repopulated by the full dump |
+--------------------------------------+--------------------------------------------------+
| ``pkg/maps/lxcmap/lxcmap.go``        | ``cilium_lxc`` is keyed by the bare IP: it is    |
|                                      | not authoritative for native-vpc pods (bpf_lxc   |
|                                      | skips it) and deletion is compare-and-delete so  |
|                                      | one VPC cannot remove another VPC's entry        |
+--------------------------------------+--------------------------------------------------+

Seams
~~~~~

*Upstream* (cache -> forwarding): the listener picks the map from
``Identity.Vni`` for both upserts and deletions, so a deletion always targets
the map the entry was written to (test-covered, including two VPCs sharing an
IP). An entry never "moves" between the two maps, because the VNI is part of
the ipcache key: a scope change is a delete of one key plus an upsert of
another.

That property has a consequence for every writer: whether an old entry is
still needed cannot be decided by looking at the address. Both watchers used
to compare bare addresses when reconciling an update, which is correct only
while the address is the whole key. Under a scope change the address is
unchanged and the key is not, so the entry of the abandoned scope survived -
and, in the pod watcher, the entry of the new scope was never written and the
deletion targeted a key that had never existed. The rule is that the old keys
are rebuilt with the VNI they were written under and compared against the keys
actually written, which is also what makes the code identical to the upstream
one when the mode is off, ``KeyWithVNI`` being the identity function there.

The shadow/revive relationship between an endpoint IP and an equally-sized CIDR
entry is resolved *within* one VNI scope (the lookup uses
``KeyWithVNI(prefix, keyVNI)``), which is what keeps that logic - designed for
one flat key space - correct when the entries live in two different BPF maps.

The Go and C key layouts are pinned by a test on the real invariant: the LPM
static prefix must equal the bit offset of the IP inside the key data.

Ordering, because it decides which of these guards is load-bearing. A container
that restarts in place keeps its pod sandbox, so no CNI call happens at all and
nothing here is touched - the endpoint, its identifiers and its ipcache entry
are the same objects before and after. A pod that is recreated does go through
CNI DEL and CNI ADD, and the two are ordered per pod by kubelet, with the
address only becoming free for another pod once DEL has returned. What is *not* ordered
that way is Cilium's own teardown: the endpoint stops its controllers with
RemoveAll rather than waiting for them, so CNI DEL returns while the removal of
the ipcache entry is still pending. The new endpoint can therefore register the
address before the old one's teardown reaches it, and every guard described
here exists for that window.

An address outlives the pod that used it. Once released it can be given to
another pod, whose endpoint registers the same (VNI, IP) key, while the
previous endpoint is still being torn down on its own schedule. Every removal
therefore names the owner as well as the key: the CiliumEndpoint and pod
watchers already matched on the pod, and the local identity synchronizer now
does the same, so a late teardown cannot take the entry of whoever holds the
address now. For an endpoint in a VPC that matters more than elsewhere, because
losing the scoped entry leaves no bare-address entry to fall back on.

Naming the pod is not always enough: a pod that comes back under its own name,
on its own address, in its own VPC has the same namespace, name, address and
VNI as the endpoint it replaces, and only a different endpoint. The
synchronizer therefore records which endpoint registered each key and refuses a
removal from any other, which is the same shape as the precondition upstream
already puts on deleting a CiliumEndpoint - it deletes by UID rather than by
name for exactly this reason.

The endpoint manager's identifier index follows the same rule from both ends.
An endpoint in a VPC registers ``vni-ipv4:<vni>:<ip>`` and no bare-address
identifier, so that index is the only way to resolve it by address. The set that was registered is kept, because recomputing the identifiers at
removal time would derive them from an endpoint whose fields may have moved on. And the
removal only drops a reference that still points at the endpoint being removed:
a pod deleted and recreated on the same address in the same VPC produces a
successor that registers the same identifier before the predecessor finishes
being torn down, and removing it then would leave the running pod with no
identifier at all.

*Downstream* (forwarding -> policy/observability): the VNI-scoped lookup yields
the peer identity that feeds the identity-keyed policy map, and the trace/drop
events carry the endpoint id from which the observability plane derives the
VNI. Neither consumer sees the (VNI, IP) key itself.

Defects found and fixed during this audit: endpoint teardown deleted the
``cilium_lxc`` entry of an overlapping IP owned by another VPC's endpoint; the
VNI key placed its padding *after* the IP field, which inflated the LPM static
prefix by 16 bits - host prefixes matched by accident (the extra bits land on
zeroed padding) but any shorter prefix would only have matched addresses whose
remaining bytes are zero.

Observability plane
-------------------

See `Observability: the (VNI, IP) chain in Hubble`_ for the narrative; the
files are ``pkg/hubble/parser/{threefour,seven,sock,debug,agent,common}``,
``pkg/hubble/parser/cell``, ``pkg/hubble/metrics/api/context.go``,
``pkg/monitor/api/types.go``, ``pkg/proxy/accesslog``, ``api/v1/flow`` and
``cilium-dbg/cmd/bpf_ipcache_{list,get}.go``.

Seams
~~~~~

*Upstream* (every other plane -> observability): the observability plane never
re-derives the (VNI, IP) pair itself. It consumes an exact context produced by
the plane below - the endpoint id in a datapath event, the cgroup id of a
socket event, the endpoint of an L7 access-log record - and only then queries
the cache plane with the resulting (VNI, IP) key. This is what keeps it correct
without duplicating the decision table.

*Interactions with the later planes*:

* the service plane change (no service translation for VPC endpoints) also
  improves the flow record: a flow from a VPC pod to a ClusterIP now carries
  the ClusterIP itself, so Hubble's service enrichment - which resolves
  *frontends* - annotates it with the service name, instead of showing a
  post-translation backend address;
* the conntrack plane exports its precondition as
  ``cilium_native_vpc_overlapping_ips`` (enabled by default), which is the
  alertable signal for the one gap that cannot be closed in the key space;
* the fragment-key change adds a VNI to a map that tools may dump; the map
  layout is therefore selected from the *pinned map* rather than from the
  process configuration, so ``cilium-dbg`` (which does not share the agent's
  config) keeps decoding it correctly.

Defects found and fixed during this audit: L7 flows had no VNI and lost all pod
metadata; L3/L4 flows never had a VNI context (the only source was a tunnel
header Cilium never sees under kube-ovn); socket-level flows had no VNI and
could be enriched with a foreign VPC's pod; debug events did not report the
VNI; ``cilium-dbg bpf ipcache get`` could not see VNI entries; and
``cilium-dbg bpf frag list`` would have decoded the VNI-scoped fragment map
with the wrong key layout.

Policy plane
------------

Scope: identity allocation, selectors, the per-endpoint policy map and the L7
proxy.

* The policy map (``cilium_policy_v2``) is keyed by **identity**, not by IP, and
  identities are VNI-distinct in native-vpc mode (the VNI identity label is a
  mandatory identity label, see ``pkg/labelsfilter``). Two pods of different
  VPCs therefore never share a policy-map entry even with identical IPs and
  identical Kubernetes labels.
* ``fromEndpoints``/``toEndpoints`` selectors resolve through the identity
  layer and are consequently VNI-scoped as well.
* ``fromCIDR``/``toCIDR`` and FQDN identities are keyed by the bare prefix; see
  `CIDR/FQDN boundary`_. They are correct for destinations outside the VPC
  address space (the normal use) and cannot distinguish two VPCs that overlap
  on the same prefix.
* **Identity space (capacity boundary).** The identity is derived from the
  label set, so adding the VNI label multiplies the number of cluster-wide
  identities by the number of VNIs that share a label set: N workloads
  replicated across M VPCs consume N*M identities instead of N. The
  cluster-wide space is ``256..65535`` (with ClusterMesh it is smaller,
  ``2^(16-clusterIDShift)`` per cluster), so a deployment must size
  ``VNIs x distinct label sets`` against it. Local (CIDR/FQDN) identities are
  unaffected because they are node-local.
* **Identity management mode (rejected at startup).** The VNI identity label is
  computed by the *agent* from the pod annotation. The operator's
  CiliumIdentity controller derives identities from pod and namespace labels
  only; with ``--identity-management-mode=operator`` (or ``both``) it would
  create identities without the VNI label, consider the agent's VNI-scoped
  identities unused and garbage collect them - silently merging all VPCs into
  one identity. native-vpc therefore requires the default (agent-managed)
  mode and refuses to start otherwise.
* **Cluster mesh (rejected at startup).** A VNI is a tunnel key of this
  cluster's OVN, so it says nothing about another cluster. Remote addresses
  would therefore arrive either without a scope - landing in the unscoped
  ipcache, which is what the local datapath falls back to and which must hold
  no address that a VPC also uses - or carrying a number that means something
  else where it came from. The check is on the pair that turns cluster mesh on:
  a cluster ID together with a mesh configuration.
* **Per-endpoint routes (rejected at startup).** ``enable-endpoint-routes``
  installs a kernel route to each endpoint's address, and the routing table has
  no notion of a VPC: the endpoints sharing an address would install one route
  between them, so the last one to regenerate would receive the traffic of all
  of them and the first CNI DEL would remove the route the others still need.
  kube-ovn owns routing in this deployment, so the mode is refused rather than
  quietly producing a shared route.
* **DNS proxy (fails closed, and says so).** The DNS proxy is reached from the
  host namespace and has only the address of the connection to attribute it to
  an endpoint. That is enough while an address belongs to one endpoint, and
  stops being enough the moment several VPCs use it, so the lookup refuses to
  answer rather than applying another VPC's rules and the query is dropped. The
  refusal used to be indistinguishable from an unknown address; it now names
  the reason, because the two call for opposite reactions - one is a missing
  endpoint, the other is DNS policy that cannot be applied to that address at
  all. Rules themselves are held per endpoint ID, so they are never mixed up.
* **L7 proxy (enforced).** A redirected connection is proxied from the host
  network namespace to the original destination address, and the policy the
  proxy applies is found again by the endpoint's address. With overlapping VPC
  subnets that address identifies three endpoints, so the policies of the
  endpoints sharing it would overwrite each other in the proxy and the last one
  to regenerate would decide what is enforced for all of them - including
  replacing an L7 policy with an L3/L4 one. An endpoint in a VPC therefore has
  no policy pushed to the proxy at all, and a policy that only the proxy could
  enforce is refused with an error naming the endpoint and its VPC rather than
  applied to whichever endpoint shares the address. This is what makes the
  boundary observable instead of merely documented.

Assembly (hive) plane
---------------------

Scope: the object graph itself. Native-vpc adds dependencies between cells
(the identity synchronizer needs the local ipcache, the Hubble parsers need the
VNI-aware getters), and there are three failure modes that no package-level
test catches:

* a constructor parameter type that no cell provides makes the **entire agent**
  fail to start (``missing type: ...``). This happened with the local-ipcache
  interface of the identity synchronizer. The graph is now verified in both
  modes: ``go test ./daemon/cmd/ -run TestAgentCell`` builds it with the
  defaults and with native-vpc enabled, because the mode adds providers and
  consumers;
* an *optional* interface that the production type stops implementing silently
  degrades the consumer to a bare-IP path. Every one of them is now guarded:
  the VNI-aware endpoint and ipcache getters by compile-time assertions
  (``pkg/hubble/parser/cell``, ``pkg/endpointmanager``), and the exact
  endpoint-by-id lookup of the L7 access log by declaring it in the consumer's
  own interface instead of asserting it at the call site;
* a guard placed inside a conditional branch can be skipped. The
  identity-management-mode check is therefore evaluated unconditionally rather
  than only when this agent enforces network policy: the combination is invalid
  either way, since it is the operator that acts on the identities.

Seams
~~~~~

*Upstream* (control -> policy): the VNI reaches the policy plane only as an
identity label. The label is injected by the endpoint metadata resolver and is
hard-kept by ``pkg/labelsfilter`` in native-vpc mode, so it cannot be filtered
away by a user label whitelist or an explicit ignore rule. Because the identity
key is the sorted label list, two pods that differ only by VNI necessarily get
different numeric identities (test-covered in ``pkg/identity/key``).

*Cross-component*: identity **allocation** must stay agent-side. The operator's
CiliumIdentity controller derives identities from pod and namespace labels and
knows nothing about the annotation, so operator-managed CIDs are rejected at
startup (see above). The operator's identity *garbage collector* is safe: it
works on identity usage (CiliumEndpoint references and heartbeats), not on
recomputed label sets.

*Downstream* (policy -> forwarding/observability): the policy map is keyed by
identity, so the VNI never appears in the datapath policy lookup - the
VNI-scoped ipcache is what selects the right identity in the first place. Hubble
policy correlation is keyed by endpoint id plus remote identity, both of which
are VNI-exact.

Conntrack and NAT plane
-----------------------

Scope: ``cilium_ct4/6_global``, the NAT maps and the datapath state derived
from them.

**This is the one plane where the (VNI, IP) pair cannot be expressed today.**
The CT key is the bare 5-tuple (``struct ipv4_ct_tuple``: addresses, ports,
protocol, direction flags); upstream only extends it with a *cluster* scope
(``cilium_per_cluster_ct_*``, a statically sized map-of-maps for ClusterMesh),
which does not generalize to hundreds of logical switches.

Failure mode
~~~~~~~~~~~~

Two local endpoints of different VPCs that share an IP can share a CT entry if
they also talk to the same peer address, port and protocol with the same
ephemeral source port. The shared entry carries the connection state, the peer
identity and any proxy redirect, so:

* the second connection can be treated as established, and Cilium only
  evaluates policy on the first packet of a connection - i.e. it can bypass the
  policy of its own VPC;
* reply packets can be attributed to the peer identity of the other VPC.

**Likelihood.** This is not a rare corner case in the deployments native-vpc
targets. Mirrored VPCs typically have not only overlapping *pod* subnets but
also the same service addresses, so two pods that share an IP frequently talk
to the same destination IP and port; the only remaining degree of freedom is
the ephemeral source port (roughly 28 000 values), which collides with
noticeable probability after a few hundred connections. Treat co-scheduling of
overlapping IPs as unsafe rather than unlikely.

Scope: conntrack state is per node, so the collision requires the two endpoints
to be **on the same node**.

Mitigations available today
~~~~~~~~~~~~~~~~~~~~~~~~~~~

* **Scheduling.** Do not co-schedule pods with overlapping IPs from different
  VPCs on the same node (pod anti-affinity, or a kube-ovn/scheduler policy that
  keeps overlapping subnets on disjoint node sets). This removes the failure
  mode entirely.
* **Detection.** The agent detects the precondition - an IP used by more than
  one local endpoint in different VNIs - and both logs it (with both endpoint
  ids) and exports it as ``cilium_native_vpc_overlapping_ips``. Alert on
  ``> 0``: a zero value means there is no CT ambiguity on that node.
* The NAT maps are inert in the supported configuration: BPF masquerade,
  kube-proxy replacement and socket LB are rejected at startup, and kube-ovn
  performs SNAT itself.

Bounded fix plan (follow-up)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The proper fix is per-VNI conntrack state. The hook already exists:
``select_ct_map4()``/``select_ct_map6()`` in ``bpf_lxc.c`` choose the CT map at
runtime and already perform a map-in-map lookup for the ClusterMesh case, and a
missing map is already handled as a fail-closed drop
(``DROP_CT_NO_MAP_FOUND``). A follow-up therefore needs:

#. a ``HASH_OF_MAPS`` outer map keyed by VNI (the existing per-cluster maps are
   an ``ARRAY_OF_MAPS`` with statically declared inner maps, which does not
   scale to many logical switches);
#. agent-side inner-map lifecycle (create on the first endpoint of a VNI,
   remove when the last one goes away);
#. CT garbage collection over the inner maps, reusing the per-cluster GC
   machinery in ``pkg/maps/ctmap``;
#. sizing: inner maps divide the CT budget per VNI.

Adding a VNI field to ``struct ipv4_ct_tuple`` instead would touch the key
layout shared by CT, NAT, DSR and service handling, and is not recommended.

Service and load-balancing plane
--------------------------------

Scope: service frontends, backends and their BPF maps.

Backends are keyed by ``(IP, port, protocol)``, so two pods of different VPCs
sharing an IP collapse into a single backend entry. Worse, a backend address is
just an IP: whichever pod owns that IP **in the sender's own VPC** is what
kube-ovn delivers to. Translating a service address for a VPC endpoint can
therefore silently redirect a client of one tenant to a pod of another.

Native-vpc closes this on two levels:

* **Configuration**: kube-proxy replacement and socket LB are rejected at
  startup.
* **Datapath**: disabling kube-proxy replacement is *not* sufficient. Only
  NodePort and HostPort frontends are gated by it; ClusterIP frontends and
  their backends are still reflected into the load-balancing tables and
  programmed into the BPF maps, and ``bpf_lxc`` calls ``lb4_lookup_service()``
  unconditionally on pod egress. ``bpf_lxc`` therefore skips the service lookup
  entirely when the endpoint has a VNI (``CONFIG(native_vpc_vni) > 0``),
  exactly like it skips the endpoint-map fast path. Service load balancing is
  left to kube-ovn (or kube-proxy), which resolves backends inside the VPC's
  own routing domain.

Consumers of the load-balancing tables that remain active are VPC-agnostic by
nature and unaffected: Hubble's service enrichment resolves *frontends*
(cluster-scoped VIPs, never pod addresses), and the health checker as well as
NodePort/HostPort reflection are gated by kube-proxy replacement.
CiliumLocalRedirectPolicy is *not* gated by it, but it redirects to a backend
address and is therefore ineffective (and would be unsafe) for VPC endpoints
under the datapath rule above.

Why ``kubeProxyReplacement: false`` is not enough
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

This is worth spelling out, because the natural assumption is that disabling
kube-proxy replacement disables Cilium's service handling:

#. the load-balancing control plane (reflectors, maps, reconciler) is
   registered unconditionally in the agent, so the BPF service and backend maps
   are created and populated;
#. only NodePort, LoadBalancer and HostPort frontends are gated by kube-proxy
   replacement - **ClusterIP frontends are reflected unconditionally**, i.e.
   every ClusterIP service of the cluster ends up in the BPF maps;
#. ``bpf_lxc`` compiles per-packet load balancing whenever socket LB is not
   *fully* enabled (``#if !defined(ENABLE_SOCKET_LB_FULL) || ...``), and also
   whenever SCTP support is enabled - both of which hold for a kube-ovn
   chaining deployment with ``socketLB.enabled: false`` and
   ``sctp.enabled: true``.

Without the datapath rule above, a pod of VPC B connecting to a ClusterIP
therefore had its destination rewritten by Cilium to a backend pod address of,
say, VPC A - and kube-ovn then resolved that address inside VPC B, either
dropping the packet or delivering it to whatever pod owns the same IP there.

Operators can verify the state on a node with:

.. code-block:: shell-session

    # the maps exist and are populated even with kubeProxyReplacement=false
    $ cilium-dbg bpf lb list | head
    # after the fix, traffic from a VPC pod to a ClusterIP must leave the pod
    # untranslated (kube-ovn / kube-proxy resolves it):
    $ cilium-dbg monitor --type trace | grep <clusterIP>

Encryption, egress gateway, masquerade and other address-keyed features
-----------------------------------------------------------------------

All of these select traffic or peers by the bare IP:

* the egress gateway matches the source IP of a pod,
* BPF masquerade and the NAT maps work on the bare tuple,
* IPsec and WireGuard select the peer by node/endpoint IP,
* SRv6 maps a **source IP** to a VRF (``cilium_srv6_vrf_v4``),
* the VTEP integration maps bare CIDRs to tunnel endpoints.

They are rejected at startup together with the LB features above, so that an
unsupported combination fails immediately and deterministically instead of
mixing two VPCs at runtime:

.. code-block:: shell-session

    $ cilium-agent --enable-native-vpc ... --kube-proxy-replacement
    level=fatal msg="native-vpc mode is incompatible with kube-proxy replacement: ..."

Verified as *not* address-keyed, and therefore unaffected: the bandwidth
manager (``cilium_throttle`` is keyed by endpoint id and direction) and the
policy map (keyed by identity).

IPv4 fragment tracking
~~~~~~~~~~~~~~~~~~~~~~

``cilium_ipv4_frag_datagrams`` records the L4 ports of a fragmented datagram so
that non-first fragments can still be classified. Its key is
``{daddr, saddr, id, proto}`` - **no VNI** - and fragment tracking is enabled by
default (``--enable-ipv4-fragment-tracking``).

This is the same collision class as conntrack: two pods that share a source IP
in different VPCs, sending fragmented datagrams to the same destination and
protocol, can collide on the 16-bit IP identifier, and the later first-fragment
overwrites the entry. The non-first fragments of the other datagram are then
classified with the wrong ports, which feeds the wrong ports into the policy
and conntrack lookups.

Two properties bound the exposure, and both mitigations of the conntrack plane
apply unchanged:

* the map is an LRU map holding only datagrams that are currently being
  reassembled, so the collision window is short - unlike a conntrack entry,
  which lives for the duration of a connection;
* the map is per node, so keeping overlapping IPs of different VPCs on disjoint
  node sets removes the failure mode, and
  ``cilium_native_vpc_overlapping_ips`` already exposes the precondition.

**This is fixed**: ``struct ipv4_frag_id`` carries a VNI field when the
datapath is compiled with the node-level ``ENABLE_NATIVE_VPC`` define, and
``pkg/maps/fragmap`` selects the matching key layout when creating the map.
Deployments without native-vpc keep the upstream layout byte for byte (12
bytes; 16 with the VNI), which the align checker enforces.

Only ``bpf_lxc`` knows the VNI (it is per-endpoint load-time config); every
other program writes and reads with VNI 0 and therefore has its own key
namespace. A datagram whose fragments were classified by different programs
would then miss the map and be dropped (``DROP_FRAG_NOT_FOUND``) instead of
being misclassified - the fail-closed direction. This does not occur in a
native-vpc deployment, where the pod path is bpf_lxc only: kube-ovn owns the
host and tunnel datapath, and the agent runs with no devices attached.

An operator that does not need fragmented traffic at all can additionally set
``--enable-ipv4-fragment-tracking=false``, which drops non-first fragments
outright (``DROP_FRAG_NOSUPPORT``).

Lifecycle plane
---------------

Scope: upgrade, restart, repair and mode changes, i.e. the time dimension of
the other planes. The recovery procedure is described above; this section is
the state-transition matrix.

Agent restart (mode unchanged)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* the endpoint's ``VNIID`` is part of the serialized endpoint, so it survives a
  restart even when the pod store is unavailable, and it is re-read from the
  annotation when the pod *is* available;
* the VNI-scoped ipcache map is recreated at startup and repopulated from the
  full ipcache dump; endpoints whose BPF programs have not been regenerated yet
  keep using the previous map object through their existing file descriptor,
  exactly like the plain ipcache;
* the CiliumEndpoint VNI annotation is re-asserted (created or backfilled).

Enabling or disabling the mode
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* two map layouts depend on the mode: the fragment key gains a VNI, and the
  VNI-scoped ipcache exists at all. A pinned map whose properties no longer
  match is unpinned and recreated by the map loader (an INFO log names the old
  and new key sizes), and both maps hold only ephemeral state, so nothing is
  lost;
* disabling the mode also sweeps a stale ``cilium_ipcache_vni`` pin, so a later
  re-enable starts from a clean map rather than inheriting entries of a
  previous VPC topology;
* a serialized ``VNIID`` is **not** restored while the mode is off. Restoring
  it would leave the endpoint half configured - VNI-scoped identifiers and
  ipcache keys plus a non-zero ``CONFIG(native_vpc_vni)``, but no VNI-scoped
  map for the agent to write to - and peers would resolve it as world. Dropping
  it returns the endpoint to the plain scheme on every plane;
* enabling the mode adds the node-level ``ENABLE_NATIVE_VPC`` define, which
  changes the datapath hash and therefore regenerates all endpoints.

Upgrade and downgrade of the agent
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

* all agents must be upgraded before native-vpc is enabled: the kvstore IP
  identity format is a stable API and an older agent rejects a VNI-scoped key
  (see `Requirements`_);
* downgrading to an agent without native-vpc support is safe by construction:
  the CiliumEndpoint annotation is ignored as an unknown annotation, the
  serialized ``VNIID`` is an unknown JSON field, and the mode-dependent maps
  are recreated with the upstream layout.

Repair
~~~~~~

A missing annotation is repaired by restarting kube-ovn-controller (which
backfills it) and then Cilium; the VNI is re-read on restore. A changed key
moves the endpoint (see `Scope changes`_), and an annotation that disappears or
is broken never downgrades an endpoint to the plain scheme.

Only two paths swap a scope, because only they rebuild everything that derives
from the VNI - the endpointmanager references, the VNI identity label and the
numeric identity, the ipcache entry, the CiliumEndpoint annotation other nodes
read and the loaded datapath configuration: the pod watcher through
``MigrateEndpointVNI``, and restore before the endpoint is exposed. The
metadata resolver also re-reads the annotation, but it only takes a first scope
(the backfill above): the endpoint is exposed by then, and swapping its scope
there would leave its endpointmanager references in the old one.

The pod watcher follows the same rule from the other side. Its entries are
placeholders that carry ``reserved:unmanaged`` until the endpoint resolves an
identity, and their scope is taken from the endpoint when there is one. For a
pod on this node it defers to the endpoint even before the endpoint exists,
because pod events are delivered before endpoint restore completes: reading the
annotation in that window would publish exactly the scope the endpoint is about
to refuse. Pods on other nodes keep using the annotation, which is the only
signal available there, and the CiliumEndpoint entry - written from the remote
endpoint's real VNI - takes precedence over it.

Operator interface
==================

``cilium bpf ipcache delete`` and ``cilium bpf ipcache update`` act on one key.
With native-vpc there are two key spaces - the unscoped ipcache holds the
addresses that are in no VPC (the host, the world, CIDR and FQDN entries), the
scoped one holds the endpoints - so a command that defaulted to the unscoped map
would report a deletion that removed nothing, and an update would place a pod
address into the space the datapath falls back to when a scoped lookup misses,
which is the one thing that space must never contain.

Both commands therefore take ``--vni``, and when the scoped map exists on the
node they refuse to run without it, naming the two choices: ``--vni <n>`` for a
VPC, ``--vni 0`` for the addresses that are in none. The refusal is what makes
the two spaces visible to whoever is debugging; the listing commands already
render the scope as part of the address.

Audit result ledger
===================

The plane-by-plane review found the following defects. They are listed because
each one is a class of mistake that can recur: the pattern column says what to
look for when reviewing a change.

+-----------+------------------------------+--------------------------------------+
| Plane     | Defect                       | Pattern                              |
+===========+==============================+======================================+
| assembly  | the agent could not start:   | a hive constructor may only take     |
|           | an unexported interface was  | types some cell provides; no         |
|           | a constructor parameter      | package-level test catches this      |
+-----------+------------------------------+--------------------------------------+
| cache     | the full ipcache dump        | code that parses a *key* must strip  |
|           | panicked on VNI keys, which  | the VNI suffix; the dump path is as  |
|           | crashed the agent from       | important as the incremental one     |
|           | ``cilium-dbg ip list``       |                                      |
+-----------+------------------------------+--------------------------------------+
| control   | remote endpoints silently    | an informer transform that drops     |
|           | lost their VNI (the CEP      | metadata also drops the scope        |
|           | informer transform dropped   |                                      |
|           | annotations)                 |                                      |
+-----------+------------------------------+--------------------------------------+
| service   | ClusterIP was translated for | disabling a feature flag does not    |
|           | VPC endpoints, redirecting a | necessarily disable its datapath:    |
|           | tenant to another tenant's   | verify what is still reflected and   |
|           | pod                          | still compiled in                    |
+-----------+------------------------------+--------------------------------------+
| control   | three annotation parsers     | one source of truth needs one        |
|           | validated differently, so    | decision table, shared by every      |
|           | the cache plane could hold a | plane that reads it                  |
|           | scope no endpoint had        |                                      |
+-----------+------------------------------+--------------------------------------+
| control   | creation and restore fell    | on a missing scope, fail closed;     |
|           | back to the plain scheme     | never merge into the shared scope    |
|           | when the annotation was      |                                      |
|           | unavailable                  |                                      |
+-----------+------------------------------+--------------------------------------+
| forwarding| the VNI LPM key had its      | an LPM static prefix must equal the  |
|           | padding after the IP, which  | bit offset of the address inside the |
|           | inflated the static prefix   | key; assert that, not the constant   |
+-----------+------------------------------+--------------------------------------+
| forwarding| endpoint teardown deleted    | a map keyed by bare IP needs         |
|           | another VPC's cilium_lxc     | compare-and-delete when IPs overlap  |
|           | entry                        |                                      |
+-----------+------------------------------+--------------------------------------+
| policy    | operator-managed identities  | anything that recomputes identities  |
|           | would drop the VNI label and | outside the agent does not know the  |
|           | garbage collect the agent's  | annotation                           |
|           | identities                   |                                      |
+-----------+------------------------------+--------------------------------------+
| encryption| SRv6 and VTEP select by bare | enumerate *all* address-keyed        |
|           | IP but were not rejected     | features, not the well known ones    |
+-----------+------------------------------+--------------------------------------+
| encryption| the IPv4 fragment key had no | any map keyed by a tuple that        |
|           | VPC scope                    | contains an address needs the scope  |
+-----------+------------------------------+--------------------------------------+
| obs       | L7 flows had no VNI and no   | an enrichment path must consume the  |
|           | pod metadata; L3/L4 flows    | scope from the event, not re-derive  |
|           | never had a VNI context      | it from an address                   |
+-----------+------------------------------+--------------------------------------+
| life      | a mode downgrade left        | state that outlives a mode switch    |
|           | endpoints half configured    | must be re-evaluated against the     |
|           |                              | mode, not restored blindly           |
+-----------+------------------------------+--------------------------------------+
| forwarding| the endpoint map is keyed by | a key with no room for the scope     |
|           | address alone, so the pods   | cannot describe a scoped resource:   |
|           | sharing one across VPCs      | do not write it rather than write an |
|           | overwrote each other; only   | entry that answers for whoever wrote |
|           | the last one written existed | last                                 |
+-----------+------------------------------+--------------------------------------+
| policy    | the proxy policy is found by | a resource identified by address     |
|           | endpoint address, so the     | downstream is as ambiguous as the    |
|           | endpoints sharing one pushed | address; refuse rather than let the  |
|           | over each other              | last writer decide for all           |
+-----------+------------------------------+--------------------------------------+
| cache     | teardown removed the ipcache | the same, one layer down: a delete   |
|           | entry of whichever pod holds | that names only the key removes      |
|           | the address now, not of the  | whatever holds it now - name the     |
|           | pod it was created for       | owner as well                        |
+-----------+------------------------------+--------------------------------------+
| control   | an endpoint removed its aux  | a key can belong to a successor by   |
|           | identifiers by recomputing   | the time a predecessor is cleaned    |
|           | them, and removed them even  | up: snapshot what was registered,    |
|           | when a successor already     | and remove only what still points at |
|           | owned the key                | the one being removed                |
+-----------+------------------------------+--------------------------------------+
| control   | the restore re-read adopted  | a value that other state is derived  |
|           | a *different* VNI, moving    | from cannot be swapped in isolation; |
|           | the endpoint between VPCs    | either rebuild the derived state or  |
|           | while its identity, its CEP  | refuse the change                    |
|           | annotation and its datapath  |                                      |
|           | config still named the old   |                                      |
|           | one - the address then       |                                      |
|           | existed in both VPCs         |                                      |
+-----------+------------------------------+--------------------------------------+
| control   | both watchers decided        | "does this entry still exist?" is a  |
|           | whether an old entry         | question about the key, and the key  |
|           | survived by comparing bare   | is the (VNI, IP) pair; an unchanged  |
|           | addresses, so a pod that     | address proves nothing               |
|           | changed VPC kept its old     |                                      |
|           | entry (and the pod watcher   |                                      |
|           | also skipped the new one     |                                      |
|           | and deleted with the wrong   |                                      |
|           | VNI)                         |                                      |
+-----------+------------------------------+--------------------------------------+

Two gaps remain by design and are documented with their mitigations: conntrack
state (the CT key cannot express the scope; mitigated by scheduling and the
``cilium_native_vpc_overlapping_ips`` alert) and CIDR/FQDN identities plus the
host-namespace L7 proxy.

Pre-production acceptance
=========================

The unit tests prove the key construction; the following must be checked on a
real cluster, because they exercise the interaction of all planes. The runnable
suite lives in ``test/native-vpc/`` (``./run-all.sh``): it creates three VPCs
whose subnets share one CIDR, pins a client and a server of every VPC to the
same two addresses, applies a deny / port-scoped / unrestricted policy
respectively, and then asserts each item below. The checks are:

#. **Isolation.** Two pods with the same IP in different VPCs, each with a
   policy selecting ``sg=web``: traffic inside each VPC is allowed, and the
   identities reported by ``cilium-dbg endpoint list`` differ.
#. **Service.** A pod of a custom VPC connects to a ClusterIP: verify with
   ``cilium-dbg monitor --type trace`` that the destination is *not* rewritten
   by Cilium, and that kube-ovn resolves it.
#. **Observability.** ``hubble observe --from-label
   'vni:io-cilium-native-vpc-vni=<vni>'`` returns only that VPC's flows, and
   both L3/L4 and L7 (DNS) flows carry ``vni_id``.
#. **Restart convergence.** Restart the agent: endpoints keep their VNI (state
   file), the VNI-scoped ipcache is repopulated
   (``cilium-dbg bpf ipcache list | grep '@vni:'``), and identities are
   unchanged.
#. **Repair.** Remove the annotation from a running pod: the endpoint keeps its
   VNI and an error is logged; restore it and confirm nothing changed.
#. **Conntrack precondition.** Schedule two overlapping-IP pods on one node and
   confirm ``cilium_native_vpc_overlapping_ips`` becomes non-zero; the
   supported configuration keeps them on disjoint nodes.
#. **Fragments.** Send a fragmented datagram between overlapping-IP pods in two
   VPCs simultaneously and confirm both are classified correctly.
#. **Mode switch.** Disable native-vpc and restart: endpoints return to the
   plain scheme, ``cilium_ipcache_vni`` is removed, and the fragment map is
   recreated with the upstream key size.

Review and verification gates
=============================

The four-plane narrative (control/cache/forwarding/observability) describes
recovery, but is not sufficient for completeness. Review every reader and
writer in the identity-resolution-chain table above and require the following
checks before merge:

* The agent object graph must still build. Constructors registered in a hive
  cell may only take types that some cell provides: an unexported (or simply
  unprovided) interface parameter makes the *whole agent* fail to start with
  ``missing type: ...``, and no unit test of the package involved catches it:

  .. code-block:: shell-session

      $ go test ./daemon/cmd/ -run TestAgentCell

* Go build/tests and formatting:

  .. code-block:: shell-session

      $ go build ./...
      $ go test ./pkg/ipcache/... ./pkg/hubble/... ./pkg/endpoint/... \
          ./pkg/endpointmanager/ ./pkg/k8s/watchers/ ./pkg/labelsfilter/ ...
      $ gofmt -l pkg/ daemon/ api/

* Real datapath compilation (``go build`` cannot validate BPF preprocessing or
  verifier-visible configuration):

  .. code-block:: shell-session

      $ make -B -C bpf bpf_lxc.o

* Load-time config generation must match the compiled BPF object exactly, and
  template/runtime tests must prove that VNI does not split the template cache
  but does change the endpoint reload hash:

  .. code-block:: shell-session

      $ cd pkg/datapath/config
      $ go run github.com/cilium/cilium/tools/dpgen \
          -path ../../../bpf/bpf_lxc.o -embed Node -kind object \
          -name BPFLXC -out /tmp/lxc_config.go
      $ diff -u lxc_config.go /tmp/lxc_config.go
      $ go test ../loader -run 'TestWrap|TestHashEndpoint|TestHashTemplate'

* Generated API files must be produced by the pinned toolchains and a second
  run must produce no diff:

  .. code-block:: shell-session

      $ make -C api/v1 proto
      $ make generate-api
      $ git diff --exit-code -- api/v1/flow/flow.pb.go \
          api/v1/models/ip_list_entry.go api/v1/server/embedded_spec.go

  When checking an uncommitted change, compare file checksums before/after the
  second generator run rather than requiring the working-tree diff to be
  empty.
