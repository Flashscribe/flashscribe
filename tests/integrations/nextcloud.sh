#!/usr/bin/env bash
# Nextcloud with Flashscribe as its primary storage: every file is an
# object (urn:oid:N). Upload over WebDAV, read it back, check the object,
# delete the file and check the object goes. See docs/integrations/nextcloud.md.
source "$(dirname "$0")/lib.sh"
NC_IMAGE=${NEXTCLOUD_IMAGE:-nextcloud:30-apache}
NC_PORT=${NC_PORT:-8089}

start_flashscribe
"$FSC" mb fs/nextcloud >/dev/null

say "Nextcloud installs itself with Flashscribe as primary storage"
cat >"$W/ports.conf" <<CONF
Listen $NC_PORT
CONF
run_container fs-nextcloud \
  -v "$W/ports.conf:/etc/apache2/ports.conf:ro" \
  -e SQLITE_DATABASE=nextcloud \
  -e NEXTCLOUD_ADMIN_USER=admin -e NEXTCLOUD_ADMIN_PASSWORD=integration-admin \
  -e NEXTCLOUD_TRUSTED_DOMAINS="127.0.0.1 localhost" \
  -e OBJECTSTORE_S3_BUCKET=nextcloud \
  -e OBJECTSTORE_S3_HOST=127.0.0.1 -e OBJECTSTORE_S3_PORT="$FS_PORT" \
  -e OBJECTSTORE_S3_KEY="$FS_USER" -e OBJECTSTORE_S3_SECRET="$FS_PASS" \
  -e OBJECTSTORE_S3_SSL=false -e OBJECTSTORE_S3_USEPATH_STYLE=true \
  -e OBJECTSTORE_S3_REGION=us-east-1 -e OBJECTSTORE_S3_AUTOCREATE=false \
  "$NC_IMAGE"
dav="http://127.0.0.1:$NC_PORT/remote.php/dav/files/admin"
auth=(-u admin:integration-admin)
for _ in $(seq 1 240); do
  curl -fsS -o /dev/null "${auth[@]}" -X PROPFIND "$dav/" 2>/dev/null && break
  sleep 2
done
curl -fsS -o /dev/null "${auth[@]}" -X PROPFIND "$dav/" || { docker logs fs-nextcloud 2>&1 | tail -30; fail "Nextcloud did not come up"; }
before=$(objects nextcloud)
echo "objects after install (skeleton files): $before" >&2

say "a file goes to the bucket and comes back"
head -c 3000000 /dev/urandom >"$W/upload.bin"
curl -fsS "${auth[@]}" -T "$W/upload.bin" "$dav/integration.bin"
curl -fsS "${auth[@]}" "$dav/integration.bin" -o "$W/download.bin"
cmp "$W/upload.bin" "$W/download.bin" || fail "the file read back differs"
after=$(objects nextcloud)
[ "$after" -gt "$before" ] || fail "no new object in the bucket ($before -> $after)"
match=$("$FSC" --json ls --recursive fs/nextcloud | python3 -c '
import json,sys
print(sum(1 for l in sys.stdin if l.strip() and json.loads(l).get("size") == 3000000))')
[ "$match" = 1 ] || fail "found $match objects of the file's size (3000000 bytes)"

say "deleting the file deletes its object"
curl -fsS "${auth[@]}" -X DELETE "$dav/integration.bin"
# The file goes to the trash bin first; emptying it removes the object.
curl -fsS "${auth[@]}" -X DELETE "http://127.0.0.1:$NC_PORT/remote.php/dav/trashbin/admin/trash" || true
for _ in $(seq 1 30); do [ "$(objects nextcloud)" -le "$before" ] && break; sleep 1; done
[ "$(objects nextcloud)" -le "$before" ] || fail "the object was not deleted ($(objects nextcloud) objects, $before before)"
echo "PASS: Nextcloud stored, served and deleted a file on Flashscribe" >&2
