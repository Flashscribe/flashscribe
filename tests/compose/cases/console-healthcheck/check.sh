# The console answers on 9001, the S3 API and health check on 9000.
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9001/)
[ "$code" = 302 ] || fail "console port / answered $code"
curl -fsS http://127.0.0.1:9001/flashscribe/console/ | grep -q Flashscribe || fail "no console on 9001"
curl -fsS http://127.0.0.1:9000/minio/health/live >/dev/null || fail "no health check on 9000"
fsc alias set c http://127.0.0.1:9000 minioadmin minioadmin
fsc mb c/check
