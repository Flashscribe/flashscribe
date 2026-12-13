#!/usr/bin/env bash
# Velero backups on Flashscribe, in a kind cluster: back up a namespace (a
# ConfigMap and a volume's files, through the node agent), delete it, and
# restore it from the bucket. See docs/integrations/velero.md.
# Needs docker, kind and kubectl; downloads the velero CLI if missing.
source "$(dirname "$0")/lib.sh"
VELERO_VERSION=${VELERO_VERSION:-v1.15.2}
AWS_PLUGIN=${VELERO_AWS_PLUGIN:-velero/velero-plugin-for-aws:v1.11.1}
CLUSTER=fs-velero
export KUBECONFIG="$W/kubeconfig"
velero_cleanup() { [ -n "${KEEP:-}" ] || kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; cleanup; }
trap velero_cleanup EXIT

if ! command -v velero >/dev/null; then
  arch=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
  curl -fsSL "https://github.com/vmware-tanzu/velero/releases/download/$VELERO_VERSION/velero-$VELERO_VERSION-linux-$arch.tar.gz" | tar -xz -C "$W"
  export PATH="$W/velero-$VELERO_VERSION-linux-$arch:$PATH"
fi

# The server listens where the kind node can reach it: the kind network's
# gateway is the host.
FS_LISTEN=0.0.0.0
start_flashscribe
"$FSC" mb fs/velero >/dev/null

say "kind cluster"
kind create cluster --name "$CLUSTER" --wait 120s >/dev/null
gw=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -m1 '\.')
[ -n "$gw" ] || fail "no IPv4 gateway on the kind network"
for img in "velero/velero:$VELERO_VERSION" "$AWS_PLUGIN" busybox:1.37; do
  docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null
  kind load docker-image "$img" --name "$CLUSTER" >/dev/null
done

say "velero install, backup location on Flashscribe (http://$gw:$FS_PORT)"
printf '[default]\naws_access_key_id=%s\naws_secret_access_key=%s\n' "$FS_USER" "$FS_PASS" >"$W/credentials"
velero install --provider aws --plugins "$AWS_PLUGIN" --image "velero/velero:$VELERO_VERSION" \
  --bucket velero --secret-file "$W/credentials" --use-volume-snapshots=false \
  --use-node-agent --default-volumes-to-fs-backup \
  --backup-location-config "region=us-east-1,s3ForcePathStyle=true,s3Url=http://$gw:$FS_PORT" \
  --wait >/dev/null
for _ in $(seq 1 60); do
  [ "$(kubectl -n velero get backupstoragelocation default -o jsonpath='{.status.phase}')" = Available ] && break
  sleep 2
done
[ "$(kubectl -n velero get backupstoragelocation default -o jsonpath='{.status.phase}')" = Available ] ||
  { kubectl -n velero logs deploy/velero --tail=30; fail "the backup location is not available"; }

say "a namespace with a ConfigMap and a volume"
kubectl create namespace demo >/dev/null
kubectl -n demo create configmap settings --from-literal=greeting=hello-from-flashscribe >/dev/null
kubectl -n demo apply -f - >/dev/null <<YAML
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: data}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 64Mi}}
---
apiVersion: v1
kind: Pod
metadata: {name: writer}
spec:
  containers:
    - name: writer
      image: busybox:1.37
      imagePullPolicy: IfNotPresent
      command: [sh, -c, "echo volume-data-survives > /data/proof.txt && sleep 3600"]
      volumeMounts: [{name: data, mountPath: /data}]
  volumes:
    - name: data
      persistentVolumeClaim: {claimName: data}
YAML
kubectl -n demo wait --for=condition=Ready pod/writer --timeout=180s >/dev/null
sleep 2

say "backup to Flashscribe"
velero backup create demo --include-namespaces demo --wait >/dev/null
phase=$(kubectl -n velero get backup demo -o jsonpath='{.status.phase}')
[ "$phase" = Completed ] || { velero backup describe demo --details; velero backup logs demo | tail -30; fail "backup phase $phase"; }
n=$(objects velero)
[ "$n" -ge 5 ] || fail "the bucket holds $n objects after the backup"
"$FSC" ls --recursive fs/velero | sed 's/^/  /' | head -20 >&2

say "delete the namespace, restore it from the bucket"
kubectl delete namespace demo --wait=true --timeout=180s >/dev/null
velero restore create demo-restore --from-backup demo --wait >/dev/null
phase=$(kubectl -n velero get restore demo-restore -o jsonpath='{.status.phase}')
[ "$phase" = Completed ] || { velero restore describe demo-restore --details; fail "restore phase $phase"; }
[ "$(kubectl -n demo get configmap settings -o jsonpath='{.data.greeting}')" = hello-from-flashscribe ] || fail "ConfigMap not restored"
kubectl -n demo wait --for=condition=Ready pod/writer --timeout=180s >/dev/null
got=$(kubectl -n demo exec writer -- cat /data/proof.txt)
[ "$got" = volume-data-survives ] || fail "volume file read back as '$got'"
echo "PASS: Velero backed up a namespace and its volume to Flashscribe and restored both" >&2
