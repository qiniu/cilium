#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium
#
# Standalone kind-based E2E: per-interface security groups with Multus PTP
# attachments and Cilium chaining.
#
# Run from a Cilium tree with the 76-interface-sg.sh test:
#
#   ./hack/kind/native-vpc-per-interface-sg.sh
#
# If the test passes a summary line is printed.  Otherwise the script exits
# with the failing line.  The cluster survives on failure; tear it down with
#   kind delete cluster --name kube-ovn
#
# Requires: docker, kind (>= 0.27), kubectl, helm, git
# Requires: the kube-ovn tree at ../kube-ovn (or set KUBEOVN_DIR)
#
# Does NOT require docker push; images are loaded directly with kind.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")"/../.. && pwd)
KUBEOVN_DIR=${KUBEOVN_DIR:-$ROOT/../kube-ovn}

CLUSTER=kube-ovn

# ---------------------------------------------------------------------------
# 1. Build a Cilium development image that carries this PR
# ---------------------------------------------------------------------------
cd "$ROOT"
# Avoid pulling upstream quay.io images; we already have the local PR image.
IMAGE="quay.io/cilium/cilium-dev:local-pr90"
OPERATOR_IMAGE="quay.io/cilium/operator-generic:local-pr90"
if ! docker image inspect "$IMAGE" &>/dev/null; then
  make dev-docker-image DOCKER_IMAGE_TAG=local-pr90
fi
if ! docker image inspect "$OPERATOR_IMAGE" &>/dev/null; then
  make dev-docker-operator-generic-image DOCKER_IMAGE_TAG=local-pr90
fi

# ---------------------------------------------------------------------------
# 2. Build or pull the kube-ovn image and the multus image
# ---------------------------------------------------------------------------
cd "$KUBEOVN_DIR"
KOVN_IMAGE="docker.io/kubeovn/kube-ovn:v1.15.10"
MULTUS_IMAGE="ghcr.io/k8snetworkplumbingwg/multus-cni:v4.2.3-thick"
BUSYBOX="docker.io/library/busybox:1.36"

# Pull any missing images on the host
for img in "$KOVN_IMAGE" "$MULTUS_IMAGE" "$BUSYBOX"; do
  docker image inspect "$img" &>/dev/null || docker pull "$img"
done

# ---------------------------------------------------------------------------
# 3. Create the cluster (kube-ovn + cilium chaining + multus)
# ---------------------------------------------------------------------------
kind delete cluster --name "$CLUSTER" 2>/dev/null || true
make kind-init

# kube-ovn's generated CNI ClusterRole in this checkout is incomplete, but
# kind-install waits for kube-ovn-cni before returning. Run the install in the
# background and repair the role as soon as the chart creates it.
make kind-install-cilium-chaining-ipv4 &
KUBEOVN_MAKE_PID=$!
for _ in $(seq 1 180); do
  if kubectl get clusterrole system:kube-ovn-cni >/dev/null 2>&1; then
    kubectl apply -f - >/dev/null <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: system:kube-ovn-cni
rules:
- apiGroups: [kubeovn.io]
  resources: [vpcs,subnets,vlans,provider-networks,iptables-eips,ovn-eips]
  verbs: [get, list, watch]
- apiGroups: ['']
  resources: [nodes,pods,services]
  verbs: [get, list, watch, patch]
- apiGroups: ['']
  resources: [nodes/status]
  verbs: [get, patch, update]
- apiGroups: ['']
  resources: [events,configmaps]
  verbs: [get, list, watch, create, patch, update]
EOF
    kubectl -n kube-system delete pod -l app=kube-ovn-cni --wait=true >/dev/null 2>&1 || true
    break
  fi
  sleep 1
done
if ! wait "$KUBEOVN_MAKE_PID"; then
  echo "kube-ovn make target did not finish cleanly; recovering the ready control plane" >&2
fi

# Kube-OVN may create ovn-default before publishing the VPC tunnel key. Do not
# start CNI/Pods until that status is observable; otherwise CNI returns
# "tunnel key ... not observed" and the install target times out permanently.
for _ in $(seq 1 180); do
  key=$(kubectl get subnet ovn-default -o jsonpath='{.status.tunnelKey}' 2>/dev/null || true)
  if [[ "$key" =~ ^[1-9][0-9]*$ ]]; then break; fi
  sleep 1
done
key=$(kubectl get subnet ovn-default -o jsonpath='{.status.tunnelKey}' 2>/dev/null || true)
[[ "$key" =~ ^[1-9][0-9]*$ ]] || { echo "ovn-default tunnel key did not converge" >&2; exit 1; }
# The current kube-ovn release can compute the VPC key in the controller cache
# without persisting it to Vpc.status. Persist the observed OVN logical-router
# key so the pod allocator's vpcTunnelKey() sees the same value.
kubectl patch vpc ovn-cluster --subresource=status --type=merge \
  -p "{\"status\":{\"tunnelKey\":$key}}" >/dev/null
kubectl -n kube-system delete pod -l app=kube-ovn-cni --wait=true >/dev/null 2>&1 || true
kubectl -n kube-system rollout status ds/kube-ovn-cni --timeout=180s
kubectl -n kube-system delete pod -l k8s-app=kube-dns --wait=true >/dev/null 2>&1 || true
kubectl -n kube-system rollout status deploy/coredns --timeout=180s

# The thick Multus daemon keeps a per-process NAD cache and is unreliable when
# a fresh test namespace is created. Replace it with thin Multus for this
# single-node test; thin mode reads the NAD through the API on each ADD.
curl -fsSL https://raw.githubusercontent.com/k8snetworkplumbingwg/multus-cni/v4.2.3/deployments/multus-daemonset.yml \
  | sed 's/:snapshot/:v4.2.3/g' | kubectl apply -f -
kubectl -n kube-system rollout status ds/kube-multus-ds --timeout=180s
kubectl get crd network-attachment-definitions.k8s.cni.cncf.io >/dev/null

# The kube-ovn controller deployment may carry a flag the running image does
# not understand (--enable-port).  Drop it.
kubectl -n kube-system patch deploy kube-ovn-controller --type=json \
  -p='[{"op":"remove","path":"/spec/template/spec/containers/0/args/40"}]' 2>/dev/null || true

# The kube-ovn CNI watches VPC objects in this release, but its generated
# ClusterRole omits that read permission. Add the minimal permission before
# waiting for the daemonset; otherwise the CNI loops forever and never creates
# /run/openvswitch/kube-ovn-daemon.sock.
kubectl apply -f - >/dev/null <<'EOF'
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: system:kube-ovn-cni
rules:
- apiGroups: [kubeovn.io]
  resources: [vpcs]
  verbs: [get, list, watch]
EOF

# Wait for essential daemonsets
for ds in cilium kube-ovn-cni ovs-ovn kube-multus-ds; do
  kubectl -n kube-system rollout status ds/$ds --timeout=300s
done

# ---------------------------------------------------------------------------
# 4. Replace Cilium with the locally built image
# ---------------------------------------------------------------------------
cd "$ROOT"
kind load docker-image --name "$CLUSTER" "$IMAGE" 2>/dev/null || true
kind load docker-image --name "$CLUSTER" "$OPERATOR_IMAGE" 2>/dev/null || true
KAPI=$(kubectl get node -l node-role.kubernetes.io/control-plane \
       -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')

helm upgrade cilium cilium/cilium --version 1.18.5 -n kube-system --reuse-values \
  --set image.repository=quay.io/cilium/cilium-dev --set image.tag=local-pr90 \
  --set operator.image.repository=quay.io/cilium/operator-generic --set operator.image.tag=local-pr90 \
  --set image.useDigest=false --set operator.image.useDigest=false \
  --set k8sServiceHost="$KAPI" --set k8sServicePort=6443 \
  --set-string extraArgs[0]=--routing-mode=native \
  --set-string extraArgs[1]=--enable-native-vpc \
  --set-string extraArgs[2]=--native-vpc-vni-annotation=ovn.kubernetes.io/tunnel_key \
  --set-string extraArgs[3]=--ipv4-native-routing-cidr=10.0.0.0/8 \
  --wait --timeout 5m

kubectl -n kube-system rollout status ds/cilium --timeout=300s

# Load busybox for the test pods
kind load docker-image --name "$CLUSTER" "$BUSYBOX" 2>/dev/null || true

# ---------------------------------------------------------------------------
# 5. Run the per-interface SG test
# ---------------------------------------------------------------------------
CLIENT_IMAGE=busybox:1.36 SERVER_IMAGE=busybox:1.36 \
  bash test/native-vpc/76-interface-sg.sh

echo "native-vpc per-interface SG E2E: PASSED"
