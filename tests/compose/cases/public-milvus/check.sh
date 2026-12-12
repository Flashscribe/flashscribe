# Milvus logs in with the legacy keys and creates its own bucket.
fsc alias set mv http://127.0.0.1:9000 minioadmin minioadmin >/dev/null || fail "alias"
fsc mb mv/a-bucket >/dev/null || fail "CreateBucket with the legacy keys"
echo segment > "$W/seg"
fsc cp "$W/seg" mv/a-bucket/files/insert_log/1/seg >/dev/null || fail "write"
[ "$(fsc cat mv/a-bucket/files/insert_log/1/seg)" = segment ] || fail "read back"
fsc ls -r mv/a-bucket/files/ | grep -q insert_log/1/seg || fail "list"
