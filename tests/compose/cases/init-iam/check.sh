# The application user and its service account can use `uploads` and only
# that; `public/` is readable anonymously; `backups` is versioned.
fsc alias set app http://127.0.0.1:9000 app app-secret-123
fsc alias set svc http://127.0.0.1:9000 appkey123456 appsecret123456
echo hi > "$W/f"
fsc cp "$W/f" app/uploads/public/f
fsc cp "$W/f" svc/uploads/s
if fsc cp "$W/f" app/backups/x 2>/dev/null; then fail "app can write backups"; fi
[ "$(curl -fsS http://127.0.0.1:9000/uploads/public/f)" = hi ] || fail "anonymous download"
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9000/uploads/s)
[ "$code" = 403 ] || fail "uploads/s is public ($code)"
fsc alias set root http://127.0.0.1:9000 admin supersecret123
fsc --json version info root/backups | grep -qi enabled || fail "backups not versioned"
