#!/usr/bin/env bash
# AI features (I4) end to end, through fsc and `fsc mcp`, against a fake
# OpenAI-compatible model (a python http.server that records every request
# and answers with fixed usage counts):
#   - no model configured / no budget: refused, nothing is sent;
#   - promptObject sends the object's text with the bearer token and model
#     name, and charges the model's usage to the bucket (fsc ai status);
#   - a user limited to docs/ is refused other objects, and their text never
#     reaches the model;
#   - remember / recall / forget within IAM; recall never returns memories
#     the caller may not read;
#   - consolidate merges memories into one with x-amz-meta-derived-from
#     and deletes the originals;
#   - the per-call cap and the daily budget refuse with AIBudgetExceeded;
#   - the LLM graph: only the configured prefixes reach the model; a user
#     never follows what only an object they cannot read says; an
#     overwrite replaces the extraction; disable removes it;
#   - the MCP tools prompt_object, recall, remember and forget.
#
#   tests/ai/run.sh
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
PORT=9480
LLM_PORT=9481
EP=http://127.0.0.1:$PORT
fail() { echo "FAIL: $*"; echo "--- server log"; tail -30 "$W/server.log" || true; echo "--- model log"; tail -5 "$W/llm.log" 2>/dev/null || true; exit 1; }
wait_http() { for _ in $(seq 1 150); do curl -fsS -o /dev/null "$1" 2>/dev/null && return 0; sleep 0.2; done; fail "no answer from $1"; }
expect_fail() { # PATTERN COMMAND...: the command fails and says PATTERN
  local pat=$1; shift
  local out
  if out=$("$@" 2>&1); then fail "should have failed: $* -> $out"; fi
  echo "$out" | grep -q -- "$pat" || fail "expected '$pat' from $*, got: $out"
}

# --- the fake model -------------------------------------------------------------------
cat > "$W/llm.py" <<'EOF'
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log = int(sys.argv[1]), sys.argv[2]
class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        with open(log, "a") as f:
            f.write(json.dumps({"path": self.path, "auth": self.headers.get("authorization"), "body": body}) + "\n")
        system = body["messages"][0]["content"]
        if "knowledge graph" in system:
            import re
            doc = body["messages"][-1]["content"].split("<document>")[1].split("</document>")[0]
            names = list(dict.fromkeys(w for w in re.split(r"[^A-Za-z0-9]+", doc) if w[:1].isupper()))
            rel = [{"source": a, "target": b, "type": "near"} for a, b in zip(names, names[1:])]
            text = json.dumps({"entities": names, "relations": rel})
        else:
          text = "Merged memory: otters hold hands and eat clams." if "merge" in system.lower() or "consolidat" in system.lower() \
            else "Otters hold hands while they sleep [1]."
        out = {"id": "x", "object": "chat.completion", "model": body["model"],
               "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
               "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
EOF
python3 "$W/llm.py" $LLM_PORT "$W/llm.log" &
PIDS="$PIDS $!"
wait_http http://127.0.0.1:$LLM_PORT/
calls() { [ -f "$W/llm.log" ] && wc -l < "$W/llm.log" || echo 0; }

# --- without a model ------------------------------------------------------------------------
start() { # extra environment...
  env "$@" FLASHSCRIBE_ROOT_USER=admin FLASHSCRIBE_ROOT_PASSWORD=adminsecret123 \
    "$B/flashscribe" server --address 127.0.0.1:$PORT "$W/d{1...4}" >> "$W/server.log" 2>&1 &
  SERVER=$!
  PIDS="$PIDS $SERVER"
  wait_http $EP/health/ready
}
stop() { kill "$SERVER"; wait "$SERVER" 2>/dev/null || true; }
start
$F alias set s $EP admin adminsecret123 >/dev/null
$F mb s/notes >/dev/null
mkdir -p "$W/f"
echo "Sea otters hold hands while they sleep so they do not drift apart." > "$W/f/otters.txt"
echo "SECRET-PLAN-42: the otter sanctuary moves in May." > "$W/f/plan.txt"
$F cp "$W/f/otters.txt" s/notes/docs/otters.txt >/dev/null
$F cp "$W/f/plan.txt" s/notes/secret/plan.txt >/dev/null
expect_fail "language model" $F ai prompt s/notes/docs/otters.txt "What do otters do?"
stop

# --- with the model -------------------------------------------------------------------------
start FLASHSCRIBE_LLM_ENDPOINT=http://127.0.0.1:$LLM_PORT FLASHSCRIBE_LLM_MODEL=fake-e2e \
  FLASHSCRIBE_LLM_TOKEN=e2e-token FLASHSCRIBE_MCP_WRITES=on
expect_fail "no AI budget" $F ai prompt s/notes/docs/otters.txt "What do otters do?"
[ "$(calls)" = 0 ] || fail "a refused call reached the model"
$F ai budget s/notes --tokens-per-day 100000 --max-tokens-per-call 4000 | grep -q "100000 tokens a day" || fail "budget"

$F --json ai prompt s/notes/docs/otters.txt "What do otters do?" > "$W/p.json"
python3 - "$W/p.json" "$W/llm.log" <<'EOF' || fail "prompt-object"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["answer"] == "Otters hold hands while they sleep [1].", r
assert r["model"] == "fake-e2e" and r["key"] == "docs/otters.txt", r
assert r["usage"] == {"promptTokens": 50, "completionTokens": 10}, r
assert len(r["passages"]) == 1, r
req = [json.loads(l) for l in open(sys.argv[2])][-1]
assert req["path"] == "/v1/chat/completions", req
assert req["auth"] == "Bearer e2e-token", req
assert req["body"]["model"] == "fake-e2e", req
text = "\n".join(m["content"] for m in req["body"]["messages"])
assert "do not drift apart" in text and "What do otters do?" in text, text
EOF
$F ai prompt s/notes/docs/otters.txt "What do otters do?" | grep -q "^Otters hold hands" || fail "prompt text output"
$F --json ai status s/notes > "$W/st.json"
python3 - "$W/st.json" <<'EOF' || fail "ai status"
import json, sys
v = json.load(open(sys.argv[1]))
assert v["model"] == "fake-e2e", v
b = v["buckets"][0]
assert b["bucket"] == "notes" and b["today"]["tokens"] == 120 and b["today"]["calls"] == 2, b
EOF

# --- a limited user ---------------------------------------------------------------------------
cat > "$W/reader.json" <<'EOF'
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::notes/docs/*"]},
 {"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::notes"],"Condition":{"StringLike":{"s3:prefix":["agents/reader/*","agents/reader/"]}}},
 {"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::notes/agents/reader/*"]}]}
EOF
$F admin user add s reader readersecret123 >/dev/null
$F admin policy create s ai-reader "$W/reader.json" >/dev/null
$F admin policy attach s ai-reader --user reader >/dev/null
$F alias set r $EP reader readersecret123 >/dev/null
before=$(calls)
expect_fail "Access Denied" $F ai prompt r/notes/secret/plan.txt "Summarize"
[ "$(calls)" = "$before" ] || fail "a denied prompt reached the model"
$F ai prompt r/notes/docs/otters.txt "Summarize" >/dev/null
grep -q "SECRET-PLAN-42" "$W/llm.log" && fail "the secret reached the model"

# --- agent memory -----------------------------------------------------------------------------
$F search enable s/notes >/dev/null
$F ai remember r/notes agents/reader "otters eat clams using rocks as tools" --tag diet --importance 0.9 | grep -q "Remembered as" || fail "remember"
$F ai remember r/notes agents/reader "otters hold hands while sleeping" --tag sleep >/dev/null
$F ai remember s/notes agents/root "otters are the root user's favourite animal" >/dev/null
expect_fail "Access Denied" $F ai remember r/notes agents/root "not mine"
expect_fail "from 0 to 1" $F ai remember r/notes agents/reader "x" --importance 7
caught_up() { $F --json search status s/notes | python3 -c "
import json,sys; b=json.load(sys.stdin)['buckets'][0]; sys.exit(0 if b['keys']==5 and b['pendingMarks']==0 else 1)"; }
for _ in $(seq 1 150); do caught_up && break; sleep 0.2; done
caught_up || fail "the search index did not catch up"
$F --json ai recall r/notes agents/reader "otters clams" -k 5 > "$W/rec.json"
python3 - "$W/rec.json" <<'EOF' || fail "recall"
import json, sys
v = json.load(open(sys.argv[1]))
m = v["memories"]
assert len(m) == 2, v
assert m[0]["text"] == "otters eat clams using rocks as tools", m
assert m[0]["tags"] == ["diet"] and m[0]["importance"] == 0.9, m
assert all(x["key"].startswith("agents/reader/mem-") for x in m), m
EOF
[ "$($F --json ai recall r/notes agents/root otters | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["memories"]))')" = 0 ] \
  || fail "the reader recalled root's memories"
$F ai recall r/notes agents/reader "sleeping" | grep -q "hold hands" || fail "recall text output"

# consolidate: one memory with derived-from, the originals deleted.
$F --json ai consolidate r/notes agents/reader --delete-originals > "$W/c.json"
python3 - "$W/c.json" "$EP" <<'EOF' || fail "consolidate"
import json, sys, boto3
from botocore.config import Config
v = json.load(open(sys.argv[1]))
assert v["consolidated"] is True and len(v["sources"]) == 2 and len(v["deleted"]) == 2, v
s3 = boto3.client("s3", endpoint_url=sys.argv[2], aws_access_key_id="admin",
                  aws_secret_access_key="adminsecret123", region_name="us-east-1",
                  config=Config(s3={"addressing_style": "path"}))
o = s3.get_object(Bucket="notes", Key=v["key"])
derived = o["Metadata"]["derived-from"].split(",")
assert sorted(derived) == sorted(v["sources"]), (derived, v)
m = json.loads(o["Body"].read())
assert m["text"] == "Merged memory: otters hold hands and eat clams.", m
assert sorted(m["tags"]) == ["diet", "sleep"] and m["importance"] == 0.9, m
for k in v["sources"]:
    try:
        s3.head_object(Bucket="notes", Key=k)
        raise SystemExit(f"{k} was not deleted")
    except s3.exceptions.ClientError:
        pass
print(v["key"])
EOF
NEW=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key"])' "$W/c.json")
$F ai consolidate r/notes agents/reader | grep -q "Nothing consolidated" || fail "consolidate with one memory"
$F ai forget "r/notes/$NEW" | grep -q "Forgot" || fail "forget"
expect_fail "Access Denied" $F ai forget "r/notes/secret/plan.txt"

# --- the budget -------------------------------------------------------------------------------
expect_fail "allows 100 per call" sh -c "$F ai budget s/notes --tokens-per-day 100 >/dev/null && $F ai prompt s/notes/docs/otters.txt 'Again?'"
$F ai budget s/notes --tokens-per-day 300 --max-tokens-per-call 300 >/dev/null
# Today's 240 tokens (four calls) leave too little for another.
expect_fail "has used" $F ai prompt s/notes/docs/otters.txt "Again?" --max-tokens 64
$F --json ai status s/notes | python3 -c "
import json,sys; b=json.load(sys.stdin)['buckets'][0]; assert b['today']['refused'] >= 1, b" || fail "refusals counted"
$F ai budget s/notes --tokens-per-day 100000 --max-tokens-per-call 4000 >/dev/null

# --- the LLM graph ----------------------------------------------------------------------------
echo "Monterey Bay Aquarium shelters Otters." > "$W/f/sanctuary.txt"
echo "Monterey rivals Seattle for Otters." > "$W/f/rival.txt"
$F cp "$W/f/sanctuary.txt" s/notes/docs/sanctuary.txt >/dev/null
$F cp "$W/f/rival.txt" s/notes/private/rival.txt >/dev/null
expect_fail "PREFIX" $F graph llm enable s/notes
$F graph llm enable s/notes docs/ private/ | grep -q "enabled" || fail "graph llm enable"
llm_done() { $F --json graph llm status s/notes | python3 -c "
import json,sys; b=json.load(sys.stdin)['buckets'][0]; sys.exit(0 if b['pending']==0 and b['extracted']>=3 else 1)"; }
for _ in $(seq 1 150); do llm_done && break; sleep 0.2; done
llm_done || fail "the LLM graph did not catch up: $($F --json graph llm status s/notes)"
$F graph llm status s/notes | grep -q "extracted 3 " || fail "graph llm status text: $($F graph llm status s/notes)"
nbs() { $F --json graph neighbors "$@" | python3 -c "
import json,sys; v=json.load(sys.stdin); [print(h['kind'], h['node']['id']) for h in v['neighbors']]"; }
nbs s/notes e:monterey > "$W/n"
grep -q "mentions o:docs/sanctuary.txt" "$W/n" || fail "root: $(cat "$W/n")"
grep -q "mentions o:private/rival.txt" "$W/n" || fail "root misses the private mention: $(cat "$W/n")"
grep -q "relates e:seattle" "$W/n" || fail "root misses a relation: $(cat "$W/n")"
nbs r/notes e:monterey > "$W/n"
grep -q "mentions o:docs/sanctuary.txt" "$W/n" || fail "reader: $(cat "$W/n")"
grep -q "private/\|seattle" "$W/n" && fail "the reader follows what only a private object says: $(cat "$W/n")"
grep -q "SECRET-PLAN-42" "$W/llm.log" && fail "an object outside the LLM graph's prefixes reached the model"
# An overwrite replaces the extraction.
echo "Lisbon keeps Penguins." > "$W/f/sanctuary.txt"
$F cp "$W/f/sanctuary.txt" s/notes/docs/sanctuary.txt >/dev/null
moved() { nbs s/notes e:lisbon | grep -q "mentions o:docs/sanctuary.txt"; }
for _ in $(seq 1 150); do moved && break; sleep 0.2; done
moved || fail "the overwrite was not extracted"
nbs s/notes e:monterey | grep -q "docs/sanctuary.txt" && fail "the old extraction is still followed"
$F graph llm disable s/notes | grep -q "disabled" || fail "graph llm disable"
[ -z "$(nbs s/notes e:lisbon)" ] || fail "disable left the layer"

# --- MCP --------------------------------------------------------------------------------------
python3 - "$F" <<'EOF' || fail "MCP tools"
import json, subprocess, sys
calls = [
  {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}},
  {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
  {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "prompt_object", "arguments": {"bucket": "notes", "key": "docs/otters.txt", "prompt": "Why?"}}},
  {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "prompt_object", "arguments": {"bucket": "notes", "key": "secret/plan.txt", "prompt": "Why?"}}},
  {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "remember", "arguments": {"bucket": "notes", "namespace": "agents/reader", "text": "otters groom their fur for warmth"}}},
  {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "remember", "arguments": {"bucket": "notes", "namespace": "agents/root", "text": "no"}}},
]
p = subprocess.run([sys.argv[1], "mcp", "r"], input="".join(json.dumps(c) + "\n" for c in calls),
                   capture_output=True, text=True, timeout=120)
assert p.returncode == 0, p.stderr
r = {m["id"]: m for m in map(json.loads, filter(str.strip, p.stdout.splitlines()))}
names = [t["name"] for t in r[2]["result"]["tools"]]
assert {"prompt_object", "recall", "remember", "forget"} <= set(names), names
assert not r[3]["result"]["isError"], r[3]
assert r[3]["result"]["structuredContent"]["answer"].startswith("Otters"), r[3]
assert r[4]["result"]["isError"] and "AccessDenied" in r[4]["result"]["content"][0]["text"], r[4]
assert not r[5]["result"]["isError"], r[5]
key = r[5]["result"]["structuredContent"]["key"]
assert key.startswith("agents/reader/mem-"), key
assert r[6]["result"]["isError"], r[6]
EOF
grep -q "SECRET-PLAN-42" "$W/llm.log" && fail "the secret reached the model"

echo "AI e2e: OK"
