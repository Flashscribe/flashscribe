#!/usr/bin/env python3
"""A Jepsen-style test of a real Flashscribe cluster.

Five server processes form a cluster (object metadata on Raft ranges with
five voters). Client threads read and write a small set of keys through
every node, with S3 conditional writes as compare-and-set:

  read            GET            -> the value, or absent (404)
  write v         PUT            -> v
  cas a -> b      PUT If-Match: "md5(a)"   (values are unique, so the ETag
                                            names the value)
  create v        PUT If-None-Match: *

while a nemesis kills (SIGKILL, then restart) and pauses (SIGSTOP/SIGCONT)
nodes, one or two at a time. Every operation is recorded with its
invocation and completion time; an operation that times out or errs on the
server side is indeterminate (it may or may not have taken effect). Keys
are used for a few seconds each, so histories stay small.

Afterwards each key's history must be linearizable as a register (the
Wing-Gong-Lowe search): some order of the operations, each taking effect
between its invocation and completion, explains every result. Then every
node is restored and must serve reads and writes again.

  tests/jepsen/run.sh            (builds, then runs this)
  DURATION=120 CLIENTS=12 tests/jepsen/run.sh
"""

import datetime
import hashlib
import hmac
import http.client
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time

BIN = sys.argv[1]
WORK = sys.argv[2] if len(sys.argv) > 2 else "."
NODES = int(os.environ.get("NODES", "5"))
DURATION = float(os.environ.get("DURATION", "90"))
CLIENTS = int(os.environ.get("CLIENTS", "10"))
KEY_SECS = float(os.environ.get("KEY_SECS", "4"))
KEYS_AT_ONCE = int(os.environ.get("KEYS_AT_ONCE", "3"))
TIMEOUT = float(os.environ.get("OP_TIMEOUT", "4"))
SEED = int(os.environ.get("SEED", str(int(time.time()))))
PORT0 = 9700
AK, SK = "admin", "adminsecret123"
BUCKET = "jepsen"
REGION = "us-east-1"

rng = random.Random(SEED)


# --- SigV4 ------------------------------------------------------------------


def _h(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def signed_request(port, method, path, body=b"", headers=None, timeout=TIMEOUT):
    headers = dict(headers or {})
    now = datetime.datetime.now(datetime.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz[:8]
    host = f"127.0.0.1:{port}"
    payload = hashlib.sha256(body).hexdigest()
    headers.update({"host": host, "x-amz-date": amz, "x-amz-content-sha256": payload})
    names = sorted(k.lower() for k in headers)
    canon_headers = "".join(f"{k}:{str(headers[k]).strip()}\n" for k in names)
    signed = ";".join(names)
    canonical = f"{method}\n{path}\n\n{canon_headers}\n{signed}\n{payload}"
    scope = f"{day}/{REGION}/s3/aws4_request"
    to_sign = f"AWS4-HMAC-SHA256\n{amz}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    k = _h(_h(_h(_h(("AWS4" + SK).encode(), day), REGION), "s3"), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={AK}/{scope}, SignedHeaders={signed}, Signature={sig}"
    )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read()
        return r.status, data, {k.lower(): v for k, v in r.getheaders()}
    finally:
        conn.close()


# --- nodes ------------------------------------------------------------------


class Node:
    def __init__(self, i):
        self.i = i
        self.port = PORT0 + i
        self.proc = None
        self.paused = False
        self.log = open(f"{WORK}/n{i}.log", "ab")

    def start(self, *extra):
        env = dict(os.environ, FLASHSCRIBE_ROOT_USER=AK, FLASHSCRIBE_ROOT_PASSWORD=SK,
                   FLASHSCRIBE_CLUSTER_METADATA="on", FLASHSCRIBE_CLUSTER_NODES=str(NODES))
        drives = f"{WORK}/n{self.i}/d{{1...3}}"
        self.proc = subprocess.Popen(
            [f"{BIN}/flashscribe", "server", "--address", f"127.0.0.1:{self.port}", drives, *extra],
            stdout=self.log, stderr=self.log, env=env)
        self.paused = False

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def kill(self):
        if self.alive():
            if self.paused:
                self.proc.send_signal(signal.SIGCONT)
            self.proc.kill()
            self.proc.wait()
        self.paused = False

    def pause(self):
        if self.alive() and not self.paused:
            self.proc.send_signal(signal.SIGSTOP)
            self.paused = True

    def resume(self):
        if self.alive() and self.paused:
            self.proc.send_signal(signal.SIGCONT)
            self.paused = False

    def ready(self, secs=120):
        end = time.time() + secs
        while time.time() < end:
            try:
                c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2)
                c.request("GET", "/health/live")
                if c.getresponse().status == 200:
                    return True
            except OSError:
                pass
            time.sleep(0.2)
        return False


def start_cluster():
    nodes = [Node(i) for i in range(1, NODES + 1)]
    nodes[0].start("--cluster-init")
    token_file = f"{WORK}/n1/d1.cluster/join-token"
    for _ in range(300):
        if os.path.exists(token_file) and os.path.getsize(token_file) > 0:
            break
        time.sleep(0.1)
    token = open(token_file).read().strip()
    for n in nodes[1:]:
        n.start("--join", token, "--join-peer", f"http://127.0.0.1:{PORT0 + 1}")
    for n in nodes:
        if not n.ready():
            try:
                tail = open(f"{WORK}/n{n.i}.log", errors="replace").read()[-4000:]
            except OSError as e:
                tail = str(e)
            sys.exit(f"node {n.i} did not start; its log ends:\n{tail}")
    return nodes


def voters(fsc):
    out = subprocess.run([fsc, "--json", "admin", "cluster", "status", "n1"],
                         capture_output=True, text=True, env=dict(os.environ, HOME=WORK))
    s = json.loads(out.stdout)
    return min((len(r["voters"]) for r in s["ranges"] if r["range"] != "0"), default=0)


# --- history ----------------------------------------------------------------

INF = float("inf")


class Op:
    __slots__ = ("key", "f", "arg", "new", "call", "ret", "status", "value", "node", "proc")

    def __init__(self, key, f, arg, new, node, proc):
        self.key, self.f, self.arg, self.new, self.node, self.proc = key, f, arg, new, node, proc
        self.call = time.monotonic()
        self.ret = INF
        self.status = "info"
        self.value = None

    def __repr__(self):
        r = "inf" if self.ret == INF else f"{self.ret - T0:.3f}"
        if self.f == "read":
            what = f"read -> {self.value!r}"
        elif self.f == "cas":
            what = f"cas {self.arg!r} -> {self.new!r}"
        else:
            what = f"{self.f} {self.new!r}"
        return f"[{self.call - T0:.3f}, {r}] p{self.proc} n{self.node} {what}: {self.status}"


HISTORY = []
HLOCK = threading.Lock()
T0 = time.monotonic()
STOP = threading.Event()
REASONS = {}  # why writes ended without an answer
known = {}  # key -> values written to it (for cas expectations)


def etag(v):
    return '"' + hashlib.md5(v.encode()).hexdigest() + '"'


def active_keys(now):
    epoch = int((now - T0) / KEY_SECS)
    return [f"k{epoch}-{j}" for j in range(KEYS_AT_ONCE)]


def client(p, nodes):
    r = random.Random(SEED * 1000 + p)
    n = 0
    while not STOP.is_set():
        key = r.choice(active_keys(time.monotonic()))
        node = r.choice(nodes)
        n += 1
        val = f"p{p}-{n}"
        x = r.random()
        with HLOCK:
            seen = list(known.get(key, []))
        if x < 0.4:
            op = Op(key, "read", None, None, node.i, p)
        elif x < 0.65 and seen:
            op = Op(key, "cas", r.choice(seen[-4:]), val, node.i, p)
        elif x < 0.75:
            op = Op(key, "create", None, val, node.i, p)
        else:
            op = Op(key, "write", None, val, node.i, p)
        if op.new is not None:
            with HLOCK:
                known.setdefault(key, []).append(op.new)
        run_op(op, node.port)
        with HLOCK:
            HISTORY.append(op)


def run_op(op, port, timeout=TIMEOUT):
    path = f"/{BUCKET}/{op.key}"
    try:
        if op.f == "read":
            st, body, _ = signed_request(port, "GET", path, timeout=timeout)
            if st == 200:
                op.status, op.value = "ok", body.decode()
            elif st == 404:
                op.status, op.value = "ok", None
            else:
                op.status = "fail"  # a read that failed changed nothing
        else:
            h = {}
            if op.f == "cas":
                h["if-match"] = etag(op.arg)
            elif op.f == "create":
                h["if-none-match"] = "*"
            st, body, _ = signed_request(port, "PUT", path, op.new.encode(), h, timeout=timeout)
            if st == 200:
                op.status = "ok"
            elif 400 <= st < 500 or (st == 503 and b"server is starting" in body):
                # 412 PreconditionFailed, 409 ConditionalRequestConflict,
                # 404 NoSuchKey for If-Match on a missing key, or a node
                # still starting (it handles nothing yet): not applied.
                op.status = "fail"
            else:
                op.status = "info"  # 5xx: may have been applied
                REASONS[f"{st} {body[:120]!r}"] = REASONS.get(f"{st} {body[:120]!r}", 0) + 1
    except ConnectionRefusedError:
        op.status = "fail"  # never reached a server
    except (OSError, http.client.HTTPException) as e:
        op.status = "fail" if op.f == "read" else "info"
        REASONS[type(e).__name__] = REASONS.get(type(e).__name__, 0) + 1
    if op.status != "info" or op.f == "read":
        op.ret = time.monotonic()


# --- nemesis ----------------------------------------------------------------


def nemesis(nodes, log):
    r = random.Random(SEED + 7)
    while not STOP.wait(r.uniform(2, 5)):
        k = 1 if r.random() < 0.6 else 2
        victims = r.sample(nodes, k)
        kind = r.choice(["kill", "pause", "kill", "pause", "mixed"])
        names = ",".join(f"n{v.i}" for v in victims)
        t = time.monotonic() - T0
        if kind == "kill" or (kind == "mixed" and k == 1):
            log.append(f"{t:7.2f} kill {names}")
            for v in victims:
                v.kill()
        elif kind == "pause":
            log.append(f"{t:7.2f} pause {names}")
            for v in victims:
                v.pause()
        else:
            log.append(f"{t:7.2f} kill n{victims[0].i}, pause n{victims[1].i}")
            victims[0].kill()
            victims[1].pause()
        if STOP.wait(r.uniform(3, 8)):
            break
        log.append(f"{time.monotonic() - T0:7.2f} heal {names}")
        for v in victims:
            v.resume()
            if not v.alive():
                v.start()


# --- checker (Wing-Gong-Lowe) -------------------------------------------------


def step(state, op):
    """(ok, new state) for applying `op` to a register holding `state`."""
    if op.f == "read":
        return state == op.value, state
    if op.f == "write":
        return True, op.new
    if op.f == "create":
        return state is None, op.new
    return state == op.arg, op.new  # cas


class _E:
    __slots__ = ("call", "i", "prev", "next", "match")

    def __init__(self, call, i):
        self.call, self.i = call, i
        self.prev = self.next = self.match = None


def linearizable(ops, budget=3_000_000):
    """Whether `ops` (one key) are linearizable as a register: True, False,
    or None when the search budget runs out. Failed ops never happened; an
    info op (no answer) may take effect any time after its call, or never;
    a read without an answer tells nothing."""
    ops = [o for o in ops if o.status == "ok" or (o.status == "info" and o.f != "read")]
    evs = []
    for i, o in enumerate(ops):
        c, r = _E(True, i), _E(False, i)
        c.match = r
        evs.append((o.call, 0, c))
        evs.append((o.ret, 1, r))
    # At equal times a call comes first (the two count as concurrent).
    evs.sort(key=lambda e: (e[0], e[1]))
    head = _E(True, -1)
    last = head
    for _, _, e in evs:
        last.next, e.prev = e, last
        last = e

    def lift(c):
        for e in (c, c.match):
            e.prev.next = e.next
            if e.next is not None:
                e.next.prev = e.prev

    def unlift(c):
        for e in (c.match, c):
            e.prev.next = e
            if e.next is not None:
                e.next.prev = e

    state, lin = None, 0
    cache, stack = set(), []
    entry = head.next
    while head.next is not None:
        budget -= 1
        if budget == 0:
            return None
        if entry is not None and entry.call:
            o = ops[entry.i]
            ok, new = step(state, o)
            nl = lin | (1 << entry.i)
            if ok and (nl, new) not in cache:
                cache.add((nl, new))
                stack.append((entry, state, lin))
                state, lin = new, nl
                lift(entry)
                entry = head.next
            else:
                entry = entry.next
            continue
        if entry is not None and ops[entry.i].status == "info":
            # Its call was never placed: it may simply not have happened.
            c = next(e for _, k, e in evs if k == 0 and e.i == entry.i)
            nl = lin | (1 << entry.i)
            if (nl, state) not in cache:
                cache.add((nl, state))
                stack.append((c, state, lin))
                lin = nl
                lift(c)
                entry = head.next
            else:
                entry = entry.next
            continue
        # A completed op not yet placed (or the end): undo the last choice.
        if not stack:
            return False
        c, state, lin = stack.pop()
        unlift(c)
        entry = c.next
    return True


def self_test():
    """The checker on hand-made histories."""
    def mk(f, call, ret, status="ok", value=None, arg=None, new=None):
        o = Op("k", f, arg, new, 0, 0)
        o.call, o.ret, o.status, o.value = call, ret, status, value
        return o
    cases = [
        ("sequential write/read", True, [mk("write", 0, 1, new="a"), mk("read", 2, 3, value="a")]),
        ("stale read", False, [mk("write", 0, 1, new="a"), mk("write", 2, 3, new="b"), mk("read", 4, 5, value="a")]),
        ("concurrent read sees either", True, [mk("write", 0, 1, new="a"), mk("write", 2, 5, new="b"),
                                               mk("read", 3, 4, value="a"), mk("read", 3, 6, value="b")]),
        ("reads go back in time", False, [mk("write", 0, 1, new="a"), mk("write", 2, 9, new="b"),
                                          mk("read", 3, 4, value="b"), mk("read", 5, 6, value="a")]),
        ("info write may happen", True, [mk("write", 0, 1, new="a"), mk("write", 2, INF, "info", new="b"),
                                         mk("read", 5, 6, value="b")]),
        ("info write may not happen", True, [mk("write", 0, 1, new="a"), mk("write", 2, INF, "info", new="b"),
                                             mk("read", 5, 6, value="a")]),
        ("info write then gone", False, [mk("write", 0, 1, new="a"), mk("write", 2, INF, "info", new="b"),
                                         mk("read", 5, 6, value="b"), mk("read", 7, 8, value="a")]),
        ("cas chain", True, [mk("create", 0, 1, new="a"), mk("cas", 2, 3, arg="a", new="b"),
                             mk("cas", 4, 5, "fail", arg="a", new="c"), mk("read", 6, 7, value="b")]),
        ("two cas from one value", False, [mk("create", 0, 1, new="a"), mk("cas", 2, 3, arg="a", new="b"),
                                          mk("cas", 4, 5, arg="a", new="c")]),
        ("two creates", False, [mk("create", 0, 3, new="a"), mk("create", 1, 4, new="b")]),
        ("read of nothing", True, [mk("read", 0, 1, value=None), mk("create", 2, 3, new="a")]),
        ("lost write", False, [mk("write", 0, 1, new="a"), mk("read", 2, 3, value=None)]),
    ]
    bad = 0
    for name, want, ops in cases:
        got = linearizable(ops)
        if got != want:
            print(f"checker self-test: {name}: got {got}, want {want}")
            bad += 1
    if bad:
        sys.exit(1)
    print(f"checker self-test: {len(cases)} histories ok")


# --- main -------------------------------------------------------------------


def main():
    global T0
    print(f"jepsen: {NODES} nodes, {CLIENTS} clients, {DURATION:.0f}s, seed {SEED}")
    nodes = start_cluster()
    fsc = f"{BIN}/fsc"
    env = dict(os.environ, HOME=WORK)
    subprocess.run([fsc, "alias", "set", "n1", f"http://127.0.0.1:{PORT0 + 1}", AK, SK],
                   env=env, capture_output=True, check=True)
    st, body, _ = signed_request(PORT0 + 1, "PUT", f"/{BUCKET}", timeout=30)
    if st != 200:
        sys.exit(f"create bucket: {st} {body[:200]!r}")
    for _ in range(120):
        if voters(fsc) >= min(5, NODES):
            break
        time.sleep(1)
    print(f"metadata ranges have {voters(fsc)} voters")

    T0 = time.monotonic()
    nlog = []
    threads = [threading.Thread(target=client, args=(p, nodes), daemon=True) for p in range(CLIENTS)]
    nem = threading.Thread(target=nemesis, args=(nodes, nlog), daemon=True)
    for t in threads:
        t.start()
    nem.start()
    time.sleep(DURATION)
    STOP.set()
    nem.join()
    for t in threads:
        t.join(TIMEOUT + 2)
    for line in nlog:
        print("  nemesis", line)

    # Heal everything; every node must come back and serve.
    for n in nodes:
        n.resume()
        if not n.alive():
            n.start()
    for n in nodes:
        if not n.ready(180):
            sys.exit(f"node {n.i} did not come back")
    # Final reads of every key through every node (part of the history).
    keys = sorted({o.key for o in HISTORY})
    deadline = time.time() + 120
    for k in keys:
        for n in nodes:
            while True:
                op = Op(k, "read", None, None, n.i, -1)
                run_op(op, n.port, timeout=30)
                if op.status == "ok" or time.time() > deadline:
                    break
                time.sleep(0.5)
            HISTORY.append(op)
            if op.status != "ok":
                sys.exit(f"final read of {k} through n{n.i} failed after healing")
    # Writes work again through every node.
    for n in nodes:
        op = Op("after-heal", "write", None, f"n{n.i}", n.i, -1)
        run_op(op, n.port, timeout=30)
        if op.status != "ok":
            sys.exit(f"write through n{n.i} failed after healing")

    counts = {}
    for o in HISTORY:
        counts.setdefault(o.f, {}).setdefault(o.status, 0)
        counts[o.f][o.status] += 1
    for f in sorted(counts):
        print(f"  {f:6} " + ", ".join(f"{s} {c}" for s, c in sorted(counts[f].items())))
    for r, c in sorted(REASONS.items(), key=lambda x: -x[1])[:6]:
        print(f"  no answer: {c} x {r}")
    ok_writes = sum(c.get("ok", 0) for f, c in counts.items() if f != "read")
    ok_reads = counts.get("read", {}).get("ok", 0)
    if ok_writes < 50 or ok_reads < 50:
        sys.exit(f"too few successful operations to mean anything ({ok_writes} writes, {ok_reads} reads)")

    by_key = {}
    for o in HISTORY:
        by_key.setdefault(o.key, []).append(o)
    bad, undecided = [], []
    for k, ops in sorted(by_key.items()):
        r = linearizable(ops)
        if r is False:
            bad.append(k)
        elif r is None:
            undecided.append(k)
    print(f"  {len(by_key)} keys checked: {len(by_key) - len(bad) - len(undecided)} linearizable, "
          f"{len(bad)} not, {len(undecided)} undecided")
    with open(f"{WORK}/history.txt", "w") as f:
        for k, ops in sorted(by_key.items()):
            f.write(f"== {k}\n")
            for o in sorted(ops, key=lambda o: o.call):
                f.write(f"{o!r}\n")
    if bad:
        k = bad[0]
        print(f"NOT LINEARIZABLE: key {k} (seed {SEED}); its history:")
        for o in sorted(by_key[k], key=lambda o: o.call):
            print("   ", o)
        sys.exit(1)
    if undecided:
        print(f"  (search budget exhausted for {', '.join(undecided)})")
    print("jepsen: ok")


if BIN == "--self-test":
    self_test()
else:
    self_test()
    main()
