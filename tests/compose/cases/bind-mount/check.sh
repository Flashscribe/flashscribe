# Writes land on the bind mount; the server runs as uid 1000 there.
fsc alias set b http://127.0.0.1:9000 minio-root minio-root-password
fsc mb b/files
echo hi > "$W/f"
fsc cp "$W/f" b/files/f
[ -n "$(ls -A "$CASE/data/minio")" ] || fail "nothing on the bind mount"
owner=$(stat -c %u "$CASE/data/minio")
[ "$owner" = 1000 ] || fail "bind mount owned by $owner, not 1000"
