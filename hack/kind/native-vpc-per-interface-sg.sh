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
if ! docker image inspect "$IMAGE" &>/dev/null; then
  make dev-docker-image DOCKER_IMAGE_TAG=local-pr90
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
make kind-init kind-install-cilium-chaining-ipv4 kind-install-multus

# The thick Multus daemon keeps a per-process NAD cache and is unreliable when
# a fresh test namespace is created. Replace it with thin Multus for this
# single-node test; thin mode reads the NAD through the API on each ADD.
curl -fsSL https://raw.githubusercontent.com/k8snetworkplumbingwg/multus-cni/v4.2.3/deployments/multus-daemonset.yml \
  | sed 's/:snapshot/:v4.2.3/g' | kubectl apply -f -
kubectl -n kube-system rollout status ds/kube-multus-ds --timeout=180s

# The kube-ovn controller deployment may carry a flag the running image does
# not understand (--enable-port).  Drop it.
kubectl -n kube-system patch deploy kube-ovn-controller --type=json \
  -p='[{"op":"remove","path":"/spec/template/spec/containers/0/args/40"}]' 2>/dev/null || true

# Wait for essential daemonsets
for ds in cilium kube-ovn-cni ovs-ovn kube-multus-ds; do
  kubectl -n kube-system rollout status ds/$ds --timeout=300s
done

# ---------------------------------------------------------------------------
# 4. Replace Cilium with the locally built image
# ---------------------------------------------------------------------------
cd "$ROOT"
kind load docker-image --name "$CLUSTER" "$IMAGE" 2>/dev/null || true
KAPI=$(kubectl get node -l node-role.kubernetes.io/control-plane \
       -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')

helm upgrade cilium cilium/cilium --version 1.18.5 -n kube-system --reuse-values \
  --set image.repository=quay.io/cilium/cilium-dev --set image.tag=local-pr90 \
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