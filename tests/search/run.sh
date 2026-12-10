#!/usr/bin/env bash
# Search (I2) end to end against a running server:
#   - fsc search enable; text, Markdown, HTML, PDF and DOCX objects become
#     searchable (BM25, vector and hybrid modes);
#   - a user allowed to read only public/ never gets a hit outside it, and
#     loses hits the moment the policy is detached;
#   - an overwritten or deleted object never comes back as it was, however
#     far the index lags (every hit is rechecked against live metadata),
#     unversioned overwrites included;
#   - minSeq (the x-flashscribe-seq header of a write) gives read-your-writes;
#   - graph (I3): links, lineage and tags become edges; neighbors, path and
#     subgraph never show or pass through what the caller cannot read; and
#     --expand adds linked objects to search hits (optionally GNN-reranked);
#     suggest proposes unlinked related objects, with the same permissions;
#   - the audit chain verifies; the search bucket is closed to S3 writes
#     and to anyone but root; disable removes the index.
#
#   pip install boto3; tests/search/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
# Keep packages pip installed for the user (HOME changes below).
export PYTHONUSERBASE="${PYTHONUSERBASE:-$(python3 -m site --user-base)}"
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
EP=http://127.0.0.1:9450
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
wait_for() { # seconds, condition...
  local n=$(( $1 * 5 )); shift
  for _ in $(seq 1 "$n"); do "$@" && return 0; sleep 0.2; done
  return 1
}
# Keys of a query's hits, one per line: hits ALIAS/BUCKET WORDS [flags...]
hits() { $F --json search query "$@" | python3 -c "import json,sys; [print(h['key']) for h in json.load(sys.stdin)['hits']]"; }
has() { grep -qx "$1"; }

FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
  "$B/flashscribe" server --address 127.0.0.1:9450 "$W/d{1...4}" > "$W/server.log" 2>&1 &
PIDS="$PIDS $!"
wait_http $EP/health/ready
$F alias set s $EP admin adminsecret123 >/dev/null

# --- documents ----------------------------------------------------------------------
$F mb --with-versioning s/docs >/dev/null
$F search enable s/docs >/dev/null
mkdir -p "$W/d"
echo "The quarterly revenue report shows revenue grew in every region." > "$W/d/report.txt"
printf '# Banana bread\n\nMash three bananas, add flour and walnuts.\n' > "$W/d/recipe.md"
echo '<html><head><script>var revenue=1;</script></head><body><p>Kangaroo sightings near the river</p></body></html>' > "$W/d/page.html"
echo "Confidential: revenue forecast and layoffs plan." > "$W/d/plan.txt"
python3 - "$W/d" <<'EOF'
import sys, zipfile, zlib
d = sys.argv[1]
content = b"BT /F1 12 Tf 72 712 Td (Platypus migration study) Tj ET"
z = zlib.compress(content)
pdf = b"%PDF-1.4\n1 0 obj << /Length " + str(len(z)).encode() + b" /Filter /FlateDecode >>\nstream\n" + z + b"\nendstream\nendobj\n%%EOF"
open(f"{d}/study.pdf", "wb").write(pdf)
with zipfile.ZipFile(f"{d}/memo.docx", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("[Content_Types].xml", "<Types/>")
    zf.writestr("word/document.xml", '<w:document><w:body><w:p><w:r><w:t>Wombat burrow survey</w:t></w:r></w:p></w:body></w:document>')
EOF
for f in report.txt recipe.md page.html study.pdf memo.docx; do $F cp "$W/d/$f" "s/docs/public/$f" >/dev/null; done
$F cp "$W/d/plan.txt" s/docs/secret/plan.txt >/dev/null
caught_up() { $F --json search status s/docs | python3 -c "
import json,sys; b=json.load(sys.stdin)['buckets'][0]; sys.exit(0 if b['keys']==6 and b['pendingMarks']==0 else 1)"; }
wait_for 30 caught_up || fail "the index did not catch up: $($F --json search status s/docs)"

hits s/docs "quarterly revenue" > "$W/h"; head -1 "$W/h" | has public/report.txt || fail "report not first: $(cat "$W/h")"
has secret/plan.txt < "$W/h" || fail "root does not find the secret plan"
hits s/docs "platypus" | has public/study.pdf || fail "PDF text not found"
hits s/docs "wombat" | has public/memo.docx || fail "DOCX text not found"
hits s/docs "kangaroo" | has public/page.html || fail "HTML text not found"
hits s/docs "revenue" --mode text | has public/page.html && fail "script text was indexed"
hits s/docs "bananas walnut" --mode vector | head -1 | has public/recipe.md || fail "vector mode"
hits s/docs "revenue" --prefix secret/ > "$W/h"; [ "$(cat "$W/h")" = secret/plan.txt ] || fail "prefix: $(cat "$W/h")"
echo "extraction and ranking: ok"

# --- a user who may read public/ only -------------------------------------------------
cat > "$W/pub.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::docs/public/*"]}]}
EOF
$F admin user add s reader readersecret123 >/dev/null
$F admin policy create s pub-reader "$W/pub.json" >/dev/null
$F admin policy attach s pub-reader --user reader >/dev/null
$F alias set r $EP reader readersecret123 >/dev/null
hits r/docs "revenue" > "$W/h"
has public/report.txt < "$W/h" || fail "reader misses a public hit"
has secret/plan.txt < "$W/h" && fail "reader got a hit outside public/"
$F admin policy detach s pub-reader --user reader >/dev/null
[ -z "$(hits r/docs "revenue")" ] || fail "hits after the policy was detached"
$F admin policy attach s pub-reader --user reader >/dev/null
echo "permissions: ok"

# --- overwrites and deletes take effect at once ----------------------------------------
echo "Nothing about money in this one." > "$W/d/report2.txt"
$F cp "$W/d/report2.txt" s/docs/public/report.txt >/dev/null
hits s/docs "quarterly revenue" | has public/report.txt && fail "an overwritten version came back"
$F rm s/docs/public/memo.docx >/dev/null
hits s/docs "wombat" | has public/memo.docx && fail "a deleted object came back"
# An unversioned bucket: every version is "null", so an overwrite is told
# apart by its content.
$F mb s/plain >/dev/null
$F search enable s/plain >/dev/null
echo "The aardvark digs at night." > "$W/d/a.txt"
$F cp "$W/d/a.txt" s/plain/a.txt >/dev/null
plain_has() { hits s/plain "$1" | has a.txt; }
wait_for 30 plain_has aardvark || fail "unversioned object not indexed"
echo "The pangolin sleeps all day." > "$W/d/a.txt"
$F cp "$W/d/a.txt" s/plain/a.txt >/dev/null
plain_has aardvark && fail "an unversioned overwrite came back"
wait_for 30 plain_has pangolin || fail "unversioned overwrite not indexed"
echo "overwrite and delete: ok"

# --- read your writes --------------------------------------------------------------------
SEQ=$(python3 - "$EP" <<'EOF'
import sys, boto3
s3 = boto3.client("s3", endpoint_url=sys.argv[1], aws_access_key_id="admin",
                  aws_secret_access_key="adminsecret123", region_name="us-east-1")
r = s3.put_object(Bucket="docs", Key="public/fresh.txt", Body=b"An okapi appeared at dawn.")
print(r["ResponseMetadata"]["HTTPHeaders"]["x-flashscribe-seq"])
EOF
)
hits s/docs "okapi" --min-seq "$SEQ" | has public/fresh.txt || fail "minSeq did not give read-your-writes"
hits s/docs "kangaroo" -k 1 | has public/page.html || fail "k=1"
echo "minSeq: ok"

# --- graph ---------------------------------------------------------------------------------
python3 - "$EP" <<'EOF'
import sys, boto3
s3 = boto3.client("s3", endpoint_url=sys.argv[1], aws_access_key_id="admin",
                  aws_secret_access_key="adminsecret123", region_name="us-east-1")
put = lambda k, b, **kw: s3.put_object(Bucket="docs", Key=k, Body=b.encode(), ContentType="text/markdown", **kw)
put("public/guide/index.md", "# Zebra handbook\n\nStart with [feeding](feeding.md); the keys are in [the vault](../../secret/vault.md).")
put("public/guide/feeding.md", "Hay twice a day, fresh water always.", Tagging="team=zoo")
put("public/guide/stripes.md", "Each stripe pattern is unique.", Tagging="team=zoo")
put("secret/vault.md", "The vault combination is never written down.")
put("public/guide/summary.txt", "Summary of the handbook.", Metadata={"derived-from": "public/guide/index.md"})
EOF
nb() { $F --json graph neighbors "$@" | python3 -c "
import json,sys; v=json.load(sys.stdin); [print(h['kind'], h['dir'], h['node']['id']) for h in v['neighbors']]"; }
linked() { nb s/docs/public/guide/index.md > "$W/l"; grep -q "references out o:public/guide/feeding.md" "$W/l" && grep -q "derived_from in o:public/guide/summary.txt" "$W/l"; }
wait_for 30 linked || fail "graph edges not indexed: $(nb s/docs/public/guide/index.md)"
nb s/docs/public/guide/index.md > "$W/n"
grep -q "references out o:secret/vault.md" "$W/n" || fail "root misses the link to the vault: $(cat "$W/n")"
grep -q "derived_from in o:public/guide/summary.txt" "$W/n" || fail "lineage: $(cat "$W/n")"
nb s/docs/public/guide/feeding.md | grep -q "shares_tag out o:public/guide/stripes.md" || fail "shares_tag: $(nb s/docs/public/guide/feeding.md)"
nb r/docs/public/guide/index.md > "$W/n"
grep -q "o:public/guide/feeding.md" "$W/n" || fail "reader misses a public neighbour: $(cat "$W/n")"
grep -q "secret/" "$W/n" && fail "reader sees a secret neighbour"
grep -q "p:" "$W/n" && fail "reader sees a prefix it may not list"
$F --json graph path s/docs public/guide/feeding.md secret/vault.md | grep -q '"found":true' || fail "root path"
$F --json graph path r/docs public/guide/feeding.md secret/vault.md | grep -q '"found":false' || fail "reader path through a secret"
$F --json graph subgraph r/docs/public/guide/index.md --depth 2 | grep -q secret/ && fail "reader subgraph"
hits s/docs "zebra handbook" --mode text -k 5 > "$W/h"
has public/guide/feeding.md < "$W/h" && fail "feeding matched without expansion (test assumption)"
hits s/docs "zebra handbook" --mode text -k 5 --expand > "$W/h"
has public/guide/feeding.md < "$W/h" || fail "expansion did not add the linked page: $(cat "$W/h")"
hits r/docs "zebra handbook" --expand | grep -q secret/ && fail "reader expanded into a secret"
hits s/docs "zebra handbook" --mode text -k 5 --expand --rerank gnn > "$W/h"
has public/guide/index.md < "$W/h" || fail "gnn rerank lost the direct hit: $(cat "$W/h")"
hits r/docs "zebra handbook" --expand --rerank gnn | grep -q secret/ && fail "reader reranked into a secret"
# suggest: the learned link model; never an existing neighbour, never a secret for the reader.
$F --json graph suggest s/docs/public/guide/stripes.md -k 20 > "$W/s"
python3 - "$W/s" <<'EOF2' || fail "suggest: $(cat "$W/s")"
import json, sys
v = json.load(open(sys.argv[1]))
assert v["node"]["id"] == "o:public/guide/stripes.md", v
assert v["model"]["objects"] >= 5, v
ids = [s["node"]["id"] for s in v["suggestions"]]
assert "o:public/guide/feeding.md" not in ids, ids   # already linked (shares_tag)
assert all(0.0 <= s["probability"] <= 1.0 for s in v["suggestions"]), v
EOF2
$F --json graph suggest r/docs/public/guide/stripes.md -k 50 | grep -q secret/ && fail "reader suggested a secret"
$F --json graph suggest r/docs/secret/vault.md | grep -q '"node":null' || fail "reader saw suggestions for a secret"
# Overwrite the handbook without its links: the old links stop counting at once.
python3 - "$EP" <<'EOF'
import sys, boto3
s3 = boto3.client("s3", endpoint_url=sys.argv[1], aws_access_key_id="admin",
                  aws_secret_access_key="adminsecret123", region_name="us-east-1")
s3.put_object(Bucket="docs", Key="public/guide/index.md", Body=b"# Zebra handbook (rewritten, no links)")
EOF
nb s/docs/public/guide/index.md | grep -q "references out" && fail "links of an overwritten version are followed"
echo "graph: ok"

# --- audit, system bucket, disable ----------------------------------------------------------
$F --json search audit s docs | python3 -c "
import json,sys; v=json.load(sys.stdin); assert v['verified'], v['broken']; assert len(v['records']) >= 10, len(v['records'])" \
  || fail "audit chain"
$F cat s/flashscribe-search/docs/manifest.json > /dev/null || fail "root cannot read the manifest"
$F cat r/flashscribe-search/docs/manifest.json > /dev/null 2>&1 && fail "a user read the search bucket"
$F cp "$W/d/plan.txt" s/flashscribe-search/docs/x >/dev/null 2>&1 && fail "root wrote to the search bucket"
$F ls s | grep -q flashscribe-search && fail "the search bucket is listed"
$F search disable s/docs >/dev/null
$F --json search status s 2>/dev/null | grep -q '"docs"' && fail "still enabled"
[ -z "$($F ls --recursive s/flashscribe-search/docs/ 2>/dev/null)" ] || fail "index files remain"
echo "audit, system bucket, disable: ok"
echo "search: ok"
