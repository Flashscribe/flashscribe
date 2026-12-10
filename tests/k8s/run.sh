#!/usr/bin/env bash
# Flashscribe on Kubernetes (M8), in a kind cluster (CI: needs docker, kind,
# kubectl and helm):
#  - the Helm chart, standalone: install, S3 round trip;
#  - the Helm chart, four pods: they form a distributed cluster from the
#    shared secret alone; S3 round trip; a pod deleted, objects still read;
#  - the operator: a FlashscribeCluster of four pods becomes Ready, serves
#    S3, and a change of its node count is refused.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli -p fs-operator --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home" KUBECONFIG="$W/kubeconfig"
mkdir -p "$HOME"
PF=""
cleanup() { [ -n "$PF" ] && kill "$PF" 2>/dev/null; [ -n "${KEEP:-}" ] || kind delete cluster --name fs-ci >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
fail() { echo "FAIL: $*"; kubectl get pods -A -o wide || true; exit 1; }
logs() { kubectl -n "$1" get pods -o wide; for p in $(kubectl -n "$1" get pods -o name); do echo "--- $p"; kubectl -n "$1" logs "$p" --tail=30 || true; done; }

# --- image, cluster ---------------------------------------------------------------
cp "$B/flashscribe" "$B/fsc" "$B/flashscribe-operator" "$W/"
docker build -q -t flashscribe:ci -f "$ROOT/tests/k8s/Dockerfile.ci" "$W" >/dev/null
kind create cluster --name fs-ci --wait 120s >/dev/null
kind load docker-image flashscribe:ci --name fs-ci >/dev/null
echo "kind cluster up, image loaded"

forward() { # namespace service
  [ -n "$PF" ] && { kill "$PF" 2>/dev/null; wait "$PF" 2>/dev/null || true; }
  kubectl -n "$1" port-forward "svc/$2" 9700:9000 >/dev/null 2>&1 & PF=$!
  for _ in $(seq 1 50); do curl -fsS -o /dev/null http://127.0.0.1:9700/health/live 2>/dev/null && return; sleep 0.2; done
  fail "port-forward to $1/$2"
}
roundtrip() { # namespace secret alias
  local pw
  pw=$(kubectl -n "$1" get secret "$2" -o jsonpath='{.data.rootPassword}' | base64 -d)
  $F alias set "$3" http://127.0.0.1:9700 admin "$pw" >/dev/null
  $F mb "$3/bucket-$3" >/dev/null
  head -c 3000000 /dev/urandom > "$W/obj-$3"
  $F cp "$W/obj-$3" "$3/bucket-$3/obj" >/dev/null
  $F cat "$3/bucket-$3/obj" | cmp -s - "$W/obj-$3" || fail "$3: object differs"
}
CHART="$ROOT/deploy/helm/flashscribe"
helm lint "$CHART" >/dev/null
helm lint "$CHART" --set replicas=4 >/dev/null
if helm template x "$CHART" --set replicas=2 >/dev/null 2>&1; then fail "the chart accepted 2 replicas"; fi
IMG=(--set image.repository=flashscribe --set image.tag=ci --set image.pullPolicy=Never --set persistence.size=1Gi)

# --- Helm, standalone -----------------------------------------------------------------
helm install one "$CHART" -n one --create-namespace "${IMG[@]}" --set drivesPerNode=2 --wait --timeout 5m >/dev/null || { logs one; fail "helm install one"; }
forward one one-flashscribe
roundtrip one one-flashscribe one
echo "helm standalone: installed, S3 round trip"

# --- Helm, distributed ------------------------------------------------------------------
helm install four "$CHART" -n four --create-namespace "${IMG[@]}" --set replicas=4 --set drivesPerNode=2 \
  --set cluster.deadSecs=15 --wait --timeout 8m >/dev/null || { logs four; fail "helm install four"; }
forward four four-flashscribe
roundtrip four four-flashscribe four
$F admin cluster status four | head -8
n=$($F --json admin cluster status four | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["nodes"]))')
[ "$n" = 4 ] || fail "the cluster has $n nodes, not 4"
kubectl -n four delete pod four-flashscribe-2 --wait=false >/dev/null
sleep 5
forward four four-flashscribe
for _ in $(seq 1 30); do $F cat four/bucket-four/obj 2>/dev/null | cmp -s - "$W/obj-four" && break; sleep 2; done
$F cat four/bucket-four/obj | cmp -s - "$W/obj-four" || { logs four; fail "read with a pod gone"; }
kubectl -n four rollout status statefulset/four-flashscribe --timeout 5m >/dev/null || { logs four; fail "pod back"; }
helm upgrade four "$CHART" -n four "${IMG[@]}" --set replicas=4 --set drivesPerNode=2 --set cluster.deadSecs=15 --wait --timeout 8m >/dev/null
[ "$(kubectl -n four get secret four-flashscribe -o jsonpath='{.data.rootPassword}' | base64 -d)" = "$($F --json alias ls | python3 -c 'import json,sys; print(json.load(sys.stdin)["four"]["secretKey"])')" ] \
  || fail "helm upgrade changed the generated password"
echo "helm distributed: four pods formed a cluster from the shared secret; reads with a pod deleted; upgrade keeps the credentials"

# --- the operator ---------------------------------------------------------------------------
kubectl apply -f "$ROOT/deploy/operator/crd.yaml" >/dev/null
diff <("$B/flashscribe-operator" crd) "$ROOT/deploy/operator/crd.yaml" >/dev/null || fail "flashscribe-operator crd differs from the file"
sed 's#image: ghcr.io/flashscribe/flashscribe:latest#image: flashscribe:ci\n          imagePullPolicy: Never#' "$ROOT/deploy/operator/operator.yaml" | kubectl apply -f - >/dev/null
kubectl -n flashscribe-operator rollout status deploy/flashscribe-operator --timeout 3m >/dev/null
kubectl create namespace ops >/dev/null
cat <<YAML | kubectl -n ops apply -f - >/dev/null
apiVersion: flashscribe.io/v1alpha1
kind: FlashscribeCluster
metadata: {name: store}
spec: {nodes: 4, drivesPerNode: 2, image: "flashscribe:ci", storage: {size: 1Gi, metadataSize: 1Gi}}
YAML
phase() { kubectl -n ops get flashscribecluster store -o jsonpath='{.status.phase}'; }
for _ in $(seq 1 150); do [ "$(phase)" = Ready ] && break; sleep 4; done
[ "$(phase)" = Ready ] || { logs ops; kubectl -n flashscribe-operator logs deploy/flashscribe-operator --tail=40; fail "operator: phase $(phase)"; }
kubectl -n ops get flashscribecluster
forward ops store
roundtrip ops store-credentials ops
kubectl -n ops patch flashscribecluster store --type merge -p '{"spec":{"nodes":5}}' >/dev/null
for _ in $(seq 1 15); do [ "$(phase)" = Invalid ] && break; sleep 2; done
[ "$(phase)" = Invalid ] || fail "operator: a node count change was not refused ($(phase))"
[ "$(kubectl -n ops get statefulset store -o jsonpath='{.spec.replicas}')" = 4 ] || fail "operator scaled the StatefulSet"
kubectl -n ops patch flashscribecluster store --type merge -p '{"spec":{"nodes":4}}' >/dev/null
for _ in $(seq 1 15); do [ "$(phase)" = Ready ] && break; sleep 2; done
[ "$(phase)" = Ready ] || fail "operator: not Ready again"
echo "operator: a FlashscribeCluster of four pods is Ready and serves S3; a node count change is refused"
echo "k8s: ok"
