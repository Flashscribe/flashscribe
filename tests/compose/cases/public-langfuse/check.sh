# Langfuse writes events and media to the bucket that mkdir made, through
# port 9090, with the default credentials.
fsc alias set lf http://127.0.0.1:9090 minio miniosecret >/dev/null || fail "alias"
fsc ls lf | grep -q 'langfuse/' || fail "bucket langfuse was not created from its directory"
echo event > "$W/ev.json"
fsc cp "$W/ev.json" lf/langfuse/events/ev.json >/dev/null || fail "write to langfuse"
[ "$(fsc cat lf/langfuse/events/ev.json)" = event ] || fail "read back"
# Restarted, the bucket and its object are still there (the mkdir runs again).
(cd "$CASE" && "${DOCKER[@]}" compose -p "$P" restart minio >/dev/null 2>&1) || fail "restart"
for _ in $(seq 1 60); do curl -fsS -o /dev/null http://127.0.0.1:9090/health/ready 2>/dev/null && break; sleep 1; done
[ "$(fsc cat lf/langfuse/events/ev.json)" = event ] || fail "object lost on restart"
