# Deterministic simulation testing

Flashscribe's durability claims are backed by deterministic simulation
testing (DST): the storage engine runs against simulated disks (and, from M5,
simulated networks and clocks), with a fault injector driven by a single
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

### What it found

| Milestone | Finding | Fix |
|---|---|---|
| M1 | A peer's failed directory fsync silently dropped another upload's new directory entry (Linux fsyncgate). | Any fsync failure takes the drive out of service until restart; writers re-check drive health right before committing. |
| M1 | redb 2.x was not deterministic (randomly seeded hash maps) and its recovery was not crash-safe. | Moved to redb 5. |
| M1 | redb can panic on I/O error paths. | `catch_unwind` around every call; a panic becomes a poisoning storage error; the backend is fail-stop. |
| M1 | Under bit rot, flipped bits decoded into plausible metadata. | Per-record CRC-32C. |
| M2 | A PUT whose metadata commit failed ambiguously (lost quorum) deleted its shard files, but the commit could be on the replica recovery picks. | Delete only on a definite rejection; orphans are cleaned at the next open. |
| M2 | A blank replica on a replaced drive counted towards the "enough replicas readable" threshold, so recovery proceeded and lost an acknowledged write. | Only existing replicas count; blank ones are rebuilt. |
| M2 | Replicas forked: a replica missed one recovery (unreadable), the others moved on, and it came back with the same seq but a different history. | Raft-style terms: positions are compared as `(term, seq)`. |
| M2 | A metadata rebuild reported success, but its temp file's directory entry had been dropped by an earlier failed directory fsync, so the rebuild reverted after restart. | Drive health is shared between the data path and metadata; nothing is rebuilt onto a drive that failed in this process; temp files are never reused. |
| M2 | Healing deleted a live object's shards when a metadata lookup failed (it took the failure as "object replaced"). | Delete only on proof (`NoSuchKey`, or a different record). |
| M2 | Bit rot in a metadata replica made redb panic, then panic again while unwinding, which aborts the process. | `set_check_integrity_on_open`: a corrupt replica fails to open cleanly and is rebuilt from the others. |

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

### What it found (M5, and M6 range merges)

| Finding | Fix |
|---|---|
| The `raft` checker was blind to Figure 8 and to forgotten votes under calm faults. | Storm mode, targeted crashes, and batch sizes of 1–2 entries (a new leader otherwise ships old entries together with its own, which masks Figure 8). |
| A leader that removed itself dropped pending reads silently; clients hung. | `Ready::dropped_reads`: abandoned reads are answered "not leader". |
| Creating a Raft store was not atomic: a crash or fsync error before redb's first header left a file that never opens again. | Built under a temporary name and renamed into place. |
| Split children got ids from each node's RNG, which restarts from its seed after a crash: two ranges with one id. | The child id derives from (parent, log index of the split). |
| A split child elected its first leader in term 1, below its initial snapshot's term 5; a replica holding only the snapshot then looked more up to date, won, and overwrote a committed entry. | A node's term never lags its snapshot's term. |
| Raft identities were node ids, so a replica destroyed and re-created (empty log) answered as the same voter to a lagging node using an old configuration, and committed entries were lost. | Replica ids with incarnations that only grow along a range's lineage; destroyed ids are tombstoned. |
| On restart, a parent's replayed split mistook a not-yet-replayed child for an empty one and reset it. | "Has state" is decided from storage, not from replay progress. |
| Range leaders reported uncommitted membership; a node could read itself as removed and drop its log. | Reports carry the committed membership only. |
| A new replica catching up from an old snapshot replayed configurations from before it was added and destroyed itself. | A replica only leaves after it has seen itself in a configuration. |
| Lock fencing tokens were log indexes, which restart in a split child. | A per-lock counter that moves with the lock. |
| Moving a voter one step at a time passed through four voters, two in one rack; losing that rack mid-move lost quorum for good. | Joint consensus: several voters change in one atomic step. |
| The planner put three of five voters in one rack while another rack only *looked* dead (partition), then that rack was lost. | At most `n - quorum` voters per rack; recently dead voters are kept rather than concentrate voters; "gone for good" only after `gone_ticks`. |
| Several garbage-collection rules stranded learners still catching up. | Only a replica that was a member and that a newer directory report omits is collected. |
| A child range whose replica came from a post-split parent snapshot could never elect a leader. | A vote request creates the empty replica (its vote is safe: it never acknowledged an entry). |
| Under fsync EIO, redb occasionally refused to reopen ("primary is corrupted despite 2-phase commit"), about one node in 1,000 seeds. Creating a store closed the new file and reopened it in the same process; closing can sync, redb ignores that error, and the reopened file showed cached pages that a failed fsync never made durable. | Creation checks the backend's failure flag after closing and fails (the node restarts) instead of reopening. Bisected and confirmed on the code of the time: 5 nodes lost in 4,000 seeds before, none after. Since the page cache outlives the process, every open also rewrites the file as it reads back and fsyncs it (`DiskBackend::make_durable_as_read`), so a process restarted after an fsync error without a reboot never builds on such pages either. |
| A metadata replica scrubbed while running was closed and reopened in the same boot. Closing can write, and when that fsync failed, the reopened file showed cached pages that never became durable (Linux keeps them as if written). They verified, the replica stayed in service and later commits built on them; after the next power loss it was truncated below its own layout, and with a dead drive too few replicas remained (`store --seed 121007935`). | `MetaStore::close` reports whether its file saw any I/O error, closing included; scrub then takes the replica out of service until a restart instead of reopening it. |
| The cluster simulation restarted nodes with the same seed, so a restarted node kept its internal session id while its op counter started over: the directory refused its reports as "superseded" and a range's new voters were never recorded (`cluster --seed 119000084 --loss rack`). The server already draws a fresh seed per start. | The simulator draws a fresh seed per node start. |
| (M6, found by the rack-loss sweep after merges changed the workload, 1 seed in 500) A leader only in the outgoing half of a joint configuration appended the final configuration, which leaves it out, then lost its followers before any got it. Its log was now the longest; the old voters needed its vote and it refused shorter logs, but it would not campaign because its latest configuration left it out: the range never elected a leader again. | A node may also campaign while the configuration that removes it is not known to be committed; it wins under the new configuration, commits it, then steps down. |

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

### What it found

| Finding | Fix |
|---|---|
| Two versions of different keys written in the same millisecond got the same version id: since order became time-based, ids were unique per key only. | Ids mix in a hash of the key. |
| Removing a key's newest version and writing the key again within the same millisecond reissued the removed version's id. | Removed versions' order is remembered (`Floors`) until the clock passes it. |
| A replica PUT sent again after its reply was lost arrived after the receiving site had removed that version, and reinstalled it there only. | Removing a replicated version leaves a tombstone; replicas of tombstoned versions are dropped. |

## Roadmap

- M6: cross-node erasure coding and the S3 path on distributed metadata,
  with node and rack loss under load.
- M7: site replication (IAM and bucket configuration converging along with
  objects), and replication with the sites' metadata on simulated Raft
  clusters.
