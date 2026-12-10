#!/usr/bin/env bash
# MCP server (I3) end to end, through `fsc mcp` over stdio as an MCP client
# would run it:
#   - initialize / tools/list / ping, notifications produce no output;
#   - list, get_object (text, range, extraction), sql (S3 Select), search
#     and explain_access as root and as a user limited to public/;
#   - the limited user never sees what it may not read (list, get, search);
#   - put_object is absent and refused until FLASHSCRIBE_MCP_WRITES=on,
#     then works within IAM;
#   - bearer credentials work over plain HTTP, wrong ones get 401.
#
#   tests/mcp/run.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
B="$ROOT/target/release"
cargo build -q --release -p fs-server -p fs-cli --manifest-path "$ROOT/Cargo.toml"
W=$(mktemp -d)
export HOME="$W/home"
mkdir -p "$HOME"
cleanup() { for p in ${PIDS:-}; do kill "$p" 2>/dev/null || true; done; [ -n "${KEEP:-}" ] && echo "kept $W" || rm -rf "$W"; }
trap cleanup EXIT
F="$B/fsc"
PIDS=""
PORT=9470
EP=http://127.0.0.1:$PORT
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
start() { # extra environment...
  env "$@" FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address 127.0.0.1:$PORT "$W/d{1...4}" >> "$W/server.log" 2>&1 &
  SERVER=$!
  PIDS="$PIDS $SERVER"
  wait_http $EP/health/ready
}
start
$F alias set s $EP admin adminsecret123 >/dev/null

# --- data -------------------------------------------------------------------------
$F mb s/kbase >/dev/null
mkdir -p "$W/f"
echo "Otters hold hands while they sleep. Funding: s3://kbase/secret/budget.txt" > "$W/f/otters.txt"
printf 'name,age,team\nAnn,41,red\nBob,17,blue\nCy,29,red\n' > "$W/f/people.csv"
echo '<html><head><script>var hidden=1;</script></head><body><h1>Field guide</h1><p>Herons nest in colonies.</p></body></html>' > "$W/f/guide.html"
echo "Secret: the otter sanctuary budget." > "$W/f/budget.txt"
$F cp "$W/f/otters.txt" s/kbase/public/otters.txt >/dev/null
$F cp "$W/f/people.csv" s/kbase/public/people.csv >/dev/null
$F cp "$W/f/guide.html" s/kbase/public/guide.html >/dev/null
$F cp "$W/f/budget.txt" s/kbase/secret/budget.txt >/dev/null
$F search enable s/kbase >/dev/null
caught_up() { $F --json search status s/kbase | python3 -c "
import json,sys; b=json.load(sys.stdin)['buckets'][0]; sys.exit(0 if b['keys']==4 and b['pendingMarks']==0 else 1)"; }
for _ in $(seq 1 150); do caught_up && break; sleep 0.2; done
caught_up || fail "the search index did not catch up"

cat > "$W/pub.json" <<'EOF'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]},
 {"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::kbase"],"Condition":{"StringLike":{"s3:prefix":["public/*","public/"]}}},
 {"Sid":"ReadPublic","Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::kbase/public/*"]}]}
EOF
$F admin user add s reader readersecret123 >/dev/null
$F admin policy create s pub-reader "$W/pub.json" >/dev/null
$F admin policy attach s pub-reader --user reader >/dev/null
$F alias set r $EP reader readersecret123 >/dev/null

# --- a scripted MCP session --------------------------------------------------------------
# session ALIAS SCRIPT.py: the script's `calls` (a list of messages) are fed to
# `fsc mcp ALIAS`; the replies, by id, go to the script's `check(replies)`.
session() {
  local alias=$1 script=$2
  python3 - "$F" "$alias" "$script" <<'EOF'
import json, subprocess, sys
fsc, alias, script = sys.argv[1:4]
ns = {}
exec(open(script).read(), ns)
lines = "".join(json.dumps(m) + "\n" for m in ns["calls"])
p = subprocess.run([fsc, "mcp", alias], input=lines, capture_output=True, text=True, timeout=120)
if p.returncode != 0:
    sys.exit(f"fsc mcp exited {p.returncode}: {p.stderr}")
out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
replies = {}
for o in out:
    for m in (o if isinstance(o, list) else [o]):
        replies[m.get("id")] = m
want = [m["id"] for m in ns["calls"] if "id" in m]
if sorted(map(str, replies)) != sorted(map(str, want)):
    sys.exit(f"replies for {sorted(replies)} but requests {want}:\n{p.stdout}")
def result(i):
    r = replies[i]
    if "error" in r:
        sys.exit(f"call {i}: protocol error {r['error']}")
    return r["result"]
def value(i):
    r = result(i)
    if r.get("isError"):
        sys.exit(f"call {i}: tool error {r['content'][0]['text']}")
    # The text block carries the same value as the structured one.
    assert json.loads(r["content"][0]["text"]) == r["structuredContent"], r
    return r["structuredContent"]
def error(i):
    r = result(i)
    assert r.get("isError"), f"call {i} should have failed: {r}"
    return r["content"][0]["text"]
ns["check"](result, value, error)
EOF
}
cat > "$W/root.py" <<'EOF'
calls = [
  {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
  {"jsonrpc": "2.0", "method": "notifications/initialized"},
  {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
  {"jsonrpc": "2.0", "id": 3, "method": "ping"},
  {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list", "arguments": {}}},
  {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list", "arguments": {"bucket": "kbase"}}},
  {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "get_object", "arguments": {"bucket": "kbase", "key": "public/otters.txt"}}},
  {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "get_object", "arguments": {"bucket": "kbase", "key": "public/otters.txt", "offset": 0, "length": 6}}},
  {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "get_object", "arguments": {"bucket": "kbase", "key": "public/guide.html", "extract": True}}},
  {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "sql", "arguments": {"bucket": "kbase", "key": "public/people.csv", "expression": "SELECT s.name FROM S3Object s WHERE s.team = 'red'"}}},
  {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "search", "arguments": {"bucket": "kbase", "query": "otter", "mode": "text"}}},
  {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "explain_access", "arguments": {"action": "s3:GetObject", "bucket": "kbase", "key": "secret/budget.txt", "user": "reader"}}},
  {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "put_object", "arguments": {"bucket": "kbase", "key": "public/new.txt", "text": "x"}}},
  {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "graph_neighbors", "arguments": {"bucket": "kbase", "key": "public/otters.txt"}}},
]
def check(result, value, error):
    assert result(1)["protocolVersion"] == "2025-06-18"
    assert result(1)["serverInfo"]["name"] == "flashscribe"
    names = [t["name"] for t in result(2)["tools"]]
    assert names == ["list", "get_object", "search", "graph_neighbors", "prompt_object", "recall", "sql", "explain_access"], names
    assert all(t["inputSchema"]["type"] == "object" for t in result(2)["tools"])
    assert result(3) == {}
    assert [b["name"] for b in value(4)["buckets"]] == ["kbase"], value(4)
    assert value(5)["prefixes"] == ["public/", "secret/"], value(5)
    assert value(6)["text"].startswith("Otters hold hands")
    assert value(7)["text"] == "Otters" and value(7)["size"] > 6
    t = value(8)["text"]
    assert "Herons nest" in t and "hidden" not in t, t
    assert value(9)["rows"] == [{"name": "Ann"}, {"name": "Cy"}], value(9)
    keys = {h["key"] for h in value(10)["hits"]}
    assert keys == {"public/otters.txt", "secret/budget.txt"}, keys
    e = value(11)
    assert e["allowed"] is False and e["principal"]["accessKey"] == "reader", e
    assert "FLASHSCRIBE_MCP_WRITES" in error(12)
    n = {(h["kind"], h["node"]["id"]) for h in value(14)["neighbors"]}
    assert ("references", "o:secret/budget.txt") in n, n
EOF
session s "$W/root.py" || fail "root session"
# Protocol errors come back as JSON-RPC errors; bad JSON is answered by fsc.
printf '%s\n' '{"jsonrpc":"2.0","id":13,"method":"nope"}' | $F mcp s | grep -q '"code":-32601' || fail "unknown method"
printf '%s\n' '{not json' | $F mcp s | grep -q '"code":-32700' || fail "parse error"
echo "root session: ok"

cat > "$W/reader.py" <<'EOF'
calls = [
  {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
  {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list", "arguments": {"bucket": "kbase", "prefix": "public/"}}},
  {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list", "arguments": {"bucket": "kbase"}}},
  {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_object", "arguments": {"bucket": "kbase", "key": "secret/budget.txt"}}},
  {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "search", "arguments": {"bucket": "kbase", "query": "otter", "mode": "text"}}},
  {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "sql", "arguments": {"bucket": "kbase", "key": "public/people.csv", "expression": "SELECT COUNT(*) AS n FROM S3Object"}}},
  {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "explain_access", "arguments": {"action": "s3:GetObject", "bucket": "kbase", "key": "public/otters.txt"}}},
  {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "explain_access", "arguments": {"action": "s3:GetObject", "bucket": "kbase", "key": "secret/budget.txt", "user": "admin"}}},
  {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "graph_neighbors", "arguments": {"bucket": "kbase", "key": "public/otters.txt"}}},
]
def check(result, value, error):
    assert result(1)["protocolVersion"] == "2024-11-05"
    keys = [o["key"] for o in value(2)["objects"]]
    assert keys == ["public/guide.html", "public/otters.txt", "public/people.csv"], keys
    assert "AccessDenied" in error(3)
    assert "AccessDenied" in error(4)
    keys = {h["key"] for h in value(5)["hits"]}
    assert keys == {"public/otters.txt"}, keys
    assert value(6)["rows"] == [{"n": 3}], value(6)
    e = value(7)
    assert e["allowed"] is True and e["reason"] == "an identity policy allows it", e
    assert e["identityPolicies"]["matched"][0]["sid"] == "ReadPublic", e
    assert "admin:GetUser" in error(8)
    ids = [h["node"]["id"] for h in value(9)["neighbors"]]
    assert not any("secret/" in i for i in ids), ids
    assert value(9)["node"]["key"] == "public/otters.txt", value(9)
EOF
session r "$W/reader.py" || fail "limited user's session"
echo "limited user: ok"

# --- bearer credentials -------------------------------------------------------------------
PING='{"jsonrpc":"2.0","id":1,"method":"ping"}'
code() { curl -s -o /dev/null -w '%{http_code}' -X POST -H 'content-type: application/json' "$@" -d "$PING" $EP/flashscribe/mcp; }
[ "$(code -H 'authorization: Bearer reader:readersecret123')" = 200 ] || fail "bearer"
[ "$(code -H 'authorization: Bearer reader:wrong')" = 401 ] || fail "wrong bearer"
[ "$(code)" = 401 ] || fail "anonymous"
[ "$(curl -s -o /dev/null -w '%{http_code}' $EP/flashscribe/mcp -H 'authorization: Bearer reader:readersecret123')" = 405 ] || fail "GET"
echo "bearer: ok"

# --- writes --------------------------------------------------------------------------------
kill "$SERVER"; wait "$SERVER" 2>/dev/null || true
start FLASHSCRIBE_MCP_WRITES=on
cat > "$W/writes.py" <<'EOF'
calls = [
  {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
  {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "put_object", "arguments": {"bucket": "kbase", "key": "public/note.md", "text": "# Note\nwritten by an agent\n"}}},
  {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "put_object", "arguments": {"bucket": "kbase", "key": "secret/x.txt", "text": "no"}}},
  {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_object", "arguments": {"bucket": "kbase", "key": "public/note.md"}}},
]
def check(result, value, error):
    names = [t["name"] for t in result(1)["tools"]]
    assert {"put_object", "remember", "forget"} <= set(names), names
    assert value(2)["etag"]
    assert "AccessDenied" in error(3)
    assert value(4)["text"] == "# Note\nwritten by an agent\n"
EOF
session r "$W/writes.py" || fail "writes"
[ "$($F cat s/kbase/public/note.md)" = "# Note
written by an agent" ] || fail "the agent's object"
$F stat s/kbase/secret/x.txt >/dev/null 2>&1 && fail "a refused write landed"
echo "writes: ok"
echo "MCP: all ok"
