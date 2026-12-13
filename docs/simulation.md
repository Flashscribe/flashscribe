# Deterministic simulation testing

Flashscribe's durability claims are backed by deterministic simulation
testing (DST): the storage engine runs against simulated disks, networks and clocks, with a fault injector driven by a single
seed. A run is a pure function of its seed, so every failure reproduces
exactly.

## Running

```bash
cargo run -p fs-sim --release -- kv --seeds 20000            # seeds 0..20000
cargo run -p fs-sim --release -- kv --seeds 20000 --start 7000000
cargo run -p fs-sim --release -- kv --seed 4711              # replay one seed
cargo run -p fs-sim --release -- kv --bitrot                 # add bit rot
cargo run -p fs-sim --release -- kv --bug skip-fsync --expect-failures
cargo run -p fs-sim --release -- store --seeds 20000          # the real object store
cargo run -p fs-sim --release -- raft --seeds 5000            # a Raft group (5 voters)
cargo run -p fs-sim --release -- raft --nodes 3 --disk        # ... on faulty simulated disks
cargo run -p fs-sim --release -- cluster --seeds 1000         # distributed metadata, random loss
cargo run -p fs-sim --release -- cluster --loss rack          # ... losing a whole rack for good
cargo run -p fs-sim --release -- repl --seeds 2000            # two sites replicating to each other
FS_SIM_TRACE_RANGE=<id> cargo run -p fs-sim --release -- cluster --seed 4711  # a range's lifecycle
FS_SIM_VERBOSE=1 cargo run -p fs-sim --release -- store --seed 4711   # print panics too
```

CI runs a new window of seeds on every build (`--start run_number × 10⁶`)
and prints a one-line repro for every failure.

A larger sweep runs nightly (`.github/workflows/dst.yml`, five times CI's
seed counts, plus every bug canary) and is published as a dashboard at
[flashscribe.dev/dst](https://flashscribe.dev/dst/): seeds run, faults
injected, operations checked, and whether each canary was caught.
`tests/sim/dashboard.py OUT` builds the same page locally.

## The disk fault model (`SimDisk`)

| Fault | Behaviour |
|---|---|
| Power loss | Everything unsynced may be lost. Each 512-byte sector of an unsynced write survives or not on its own, which models reordering and torn writes. |
| Namespace | create/remove/rename are not durable until `sync_dir`. Unsynced namespace ops survive as an in-order prefix. |
| fsync EIO | `sync`/`sync_dir` can fail. The failed batch never becomes durable, even if a later sync succeeds, but it stays readable until power loss. This is Linux "fsyncgate" behaviour. |
| Bit rot | Optionally flips one durable bit per file per power cycle. |
| Scheduled crash | The Nth operation fails and the disk goes dark until the next power cycle; old file handles are stale afterwards. |

Every seed draws its own fault mix ("swarm testing"), so some seeds never
fail an fsync while others fail one in twenty.

## Writing a workload

A workload:

1. owns a reference model of what must be true;
2. drives the subject with seeded random operations;
3. crashes and recovers it;
4. checks invariants after each recovery.

`workloads/kv.rs` is the template. Its invariants are durability (each key
holds the last acknowledged value or an in-flight one), no phantom keys,
read-your-writes, and, under bit rot, integrity (corruption is never served).

One subtlety: a simulated crash returns errors rather than killing the
process. A buggy subject can "acknowledge" an operation after the crash
point, which is impossible in reality. Workloads must therefore check
`disk.is_crashed()` before counting an acknowledgement.

## Canaries

A simulator that never fails is indistinguishable from one that tests
nothing. Each workload can be built with known bugs, and CI asserts the
simulator catches each of them (`--bug NAME --expect-failures`). Add a
canary whenever you add a fault or an invariant.

| Workload | Canary | Caught as |
|---|---|---|
| `kv` | `skip-fsync`, `skip-dir-sync`, `no-checksum`, `ignore-fsync-error` | lost or corrupt acknowledged writes |
| `raft` | `stale-read` (reads without ReadIndex) | not linearizable |
| `raft` | `early-ack` (acknowledge before commit) | not linearizable |
| `raft` | `forget-vote` (vote not persisted) | two leaders in one term |
| `raft` | `commit-old-terms` (Figure 8 of the Raft paper) | a committed entry overwritten |
| `cluster` | `follower-reads` (reads without confirming leadership) | not linearizable |
| `cluster` | `reuse-replica-ids` (a replica that lost its log keeps its Raft id) | two leaders in a term; entries applied differently |
| `repl` | `same-salt` (both sites order new versions with the same salt) | the sites list different versions |
| `cluster` | `merge-skip-freeze` (a range is merged without freezing it first, so it keeps taking writes after its state was shipped) | not linearizable (acknowledged writes lost) |

`commit-old-terms` needs a specific chain of three short-lived leaders; random
search finds it about once in 5,000 seeds, so CI replays a known seed, and
`fs-raft`'s unit tests also script Figure 8 directly.

## The object store workload (`fs-sim store`)

This runs the real `fs-meta`, `fs-ec` and `fs-store` code (redb included)
on a simulated machine with `--drives N` drives (default 4) sharing one power
supply.

- **Concurrency.** Several client tasks plus a racing writer and reader on one
  hot key run under the seeded `Executor`. `YieldingDisk` yields before every
  disk operation, so interleavings are a function of the seed.
- **Faults.** Each seed draws a swarm mix: power loss (which may hit during
  recovery), torn sectors, lost namespace ops, and fsync EIO with fsyncgate
  semantics. `--bitrot` adds bit flips.
- **Drive failures.** Between epochs, drives die and are replaced by empty
  ones within a budget. At most `m` drives may be *degraded* at once (dead,
  replaced but not yet healed, or hit by an fsync error since the last clean
  heal). At most one metadata drive may lack a valid replica.
- **Healing.** Quick or deep heals run at random. A clean heal clears the
  degraded set.
- **Invariants checked after every recovery:**
  - **durability under drive loss:** with at most `m` drives degraded, every
    key reads back as its last acknowledged state or an in-flight one, and
    reads must succeed;
  - **integrity:** content matches size and checksums; under bit rot, only
    values ever written are served;
  - **read-your-writes** and **snapshot reads** while running;
  - **listing:** equals the model;
  - **no orphans:** on any online drive;
  - **after a clean heal:** every online drive holds every referenced shard.

  Recovery or heal failing on healthy hardware is a violation, never a skip.

Use `FS_SIM_TRACE=1` to print an event log for one seed. On a failure it
also prints the on-disk state of the affected object's shards.

## The Raft workload (`fs-sim raft`)

A whole Raft group ([`fs_raft`](../crates/fs-raft)) runs on one seeded
timeline. Every message has its own latency (sometimes hundreds of
milliseconds, so messages arrive far out of order) and may be dropped or
duplicated. Faults: partitions (random splits, an isolated leader, one-way
cuts, "bridge" partitions where one node sees both sides), per-node clock
drift (each node ticks at 0.5–2× the nominal rate), process pauses
(messages queue until the process resumes), crashes, log compaction, and
membership changes, including swaps of two voters through a joint
configuration. Half the seeds run in **storm mode**: faults every few
milliseconds, quick crash-restarts, leaders killed or cut off right after
winning, voters killed right after voting. With `--disk`, each node's log
lives in redb on its own faulty `SimDisk`; a storage error makes that node
fail-stop and restart.

Clients write, read and compare-and-set registers through whichever node
they believe leads; commands carry client sessions, so a duplicated or
retried request runs once (Ongaro's dissertation, §6.3).

Checked: at most one leader per term; every node applies the same entry
at each index and reaches the same state; the client history is
**linearizable** (`fs_sim::linear`, Wing–Gong search with Lowe's cache);
after the faults stop, the group elects a leader, serves every client, and
all members converge.

## The cluster workload (`fs-sim cluster`)

Distributed metadata ([`fs_cluster`](../crates/fs-cluster)): six nodes in
three racks run many Raft ranges, splitting as keys accumulate; the
directory, the rack-aware planner and replica moves run as in production,
and so do merges: the workload deletes more than it writes after its first
40%, so ranges shrink and adjacent small ones merge (in about nine seeds out
of ten).
On top of the transient faults above, each seed loses **nothing, one node,
or a whole rack for good** (storage included), and a seventh node joins with
a join token. Clients write, delete, read and compare-and-set registers, LIST
the whole key space across ranges, and take lease locks.

Checked, per range: election safety and state-machine safety. Globally:
linearizability, with each LIST counted as a read of every key at some
instant between its call and return (this is what "strongly consistent
LIST" means here); lock grants never overlap in the lease clock and their
fencing tokens only grow; and after the faults stop (lost nodes stay
lost), every client completes operations and every range ends with its full
voter count on live nodes, spread over distinct racks where the racks
allow; no merge is left waiting, and no live node keeps a replica of an
absorbed range or a frozen one.

## The replication workload (`fs-sim repl`)

Two sites, each a real `ObjectStore` on simulated drives under the real S3
layer, replicate one versioned bucket to each other (rules with delete
markers and version removals). Each site has its own clock, skewed by up
to 5 s, and its own version-order salt. A seed interleaves, on both sites,
new versions of a few shared keys (so writes race), delete markers,
removal of any version a site holds, tag changes on a site's own versions,
and deliveries of each site's oldest queued task. A delivery can fail
before reaching the other site (it stays queued) or after the other site
applied it (it is sent again), as at-least-once delivery over a network
does. Then both queues drain.

Invariants: both sites list the same versions and delete markers per key,
in the same order, with the same ids, ETags and sizes; that set is exactly
what was written and not removed on either site; contents and tags read
back as written.
