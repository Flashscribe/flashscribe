//! Small deterministic cluster tests. The heavy testing (faults, many
//! seeds, linearizability) is the simulator's `raft` workload.

use std::collections::{BTreeMap, BTreeSet};

use crate::*;

struct Cluster {
    nodes: BTreeMap<NodeId, Raft<MemStorage>>,
    applied: BTreeMap<NodeId, Vec<Vec<u8>>>,
    reads: BTreeMap<NodeId, Vec<ReadState>>,
    cut: BTreeSet<(NodeId, NodeId)>,
    down: BTreeSet<NodeId>,
}

impl Cluster {
    fn new(n: u64) -> Self {
        let snap = Snapshot {
            meta: SnapshotMeta {
                membership: Membership::voters(1..=n),
                ..SnapshotMeta::default()
            },
            data: Vec::new(),
        };
        let mut c = Self {
            nodes: BTreeMap::new(),
            applied: BTreeMap::new(),
            reads: BTreeMap::new(),
            cut: BTreeSet::new(),
            down: BTreeSet::new(),
        };
        for id in 1..=n {
            c.add(id, MemStorage::new(snap.clone()));
        }
        c
    }

    fn add(&mut self, id: NodeId, st: MemStorage) {
        let r = Raft::new(Config::new(id), st, 0).expect("new");
        self.nodes.insert(id, r);
        self.applied.insert(id, Vec::new());
    }

    fn isolate(&mut self, id: NodeId) {
        for other in self.nodes.keys().copied().collect::<Vec<_>>() {
            self.cut.insert((id, other));
            self.cut.insert((other, id));
        }
    }

    fn heal(&mut self) {
        self.cut.clear();
    }

    /// Delivers messages until quiet, without ticking.
    fn settle(&mut self) {
        self.settle_if(|_| true);
    }

    /// Like `settle`, dropping messages for which `keep` is false.
    fn settle_if(&mut self, keep: impl Fn(&Message) -> bool) {
        for _ in 0..1000 {
            let mut msgs = Vec::new();
            for (id, r) in &mut self.nodes {
                let rd = r.ready().expect("ready");
                if let Some(s) = rd.snapshot {
                    let v: Vec<Vec<u8>> = if s.data.is_empty() {
                        Vec::new()
                    } else {
                        s.data.split(|b| *b == b',').map(<[u8]>::to_vec).collect()
                    };
                    self.applied.insert(*id, v);
                }
                for e in rd.committed {
                    if let Payload::Command(d) = e.payload {
                        self.applied.get_mut(id).expect("node").push(d);
                    }
                }
                self.reads.entry(*id).or_default().extend(rd.reads);
                msgs.extend(rd.messages);
            }
            if msgs.is_empty() {
                return;
            }
            for m in msgs {
                if self.down.contains(&m.to) || self.cut.contains(&(m.from, m.to)) || !keep(&m) {
                    continue;
                }
                if let Some(r) = self.nodes.get_mut(&m.to) {
                    r.step(m).expect("step");
                }
            }
        }
        panic!("no quiescence");
    }

    fn tick(&mut self, n: usize) {
        for _ in 0..n {
            for (id, r) in &mut self.nodes {
                if !self.down.contains(id) {
                    r.tick().expect("tick");
                }
            }
            self.settle();
        }
    }

    fn leaders(&self) -> Vec<NodeId> {
        self.nodes
            .iter()
            .filter(|(id, r)| !self.down.contains(id) && r.status().role == Role::Leader)
            .map(|(id, _)| *id)
            .collect()
    }

    fn leader(&mut self) -> NodeId {
        for _ in 0..200 {
            let l = self.leaders();
            if l.len() == 1 {
                return l[0];
            }
            self.tick(1);
        }
        panic!("no leader: {:?}", self.leaders());
    }
}

#[test]
fn elects_and_replicates() {
    let mut c = Cluster::new(3);
    let l = c.leader();
    for i in 0..5u8 {
        c.nodes
            .get_mut(&l)
            .expect("leader")
            .propose(vec![b'a' + i])
            .expect("propose");
    }
    c.settle();
    c.tick(3); // heartbeats carry the commit index
    for id in 1..=3 {
        assert_eq!(
            c.applied[&id],
            [b"a", b"b", b"c", b"d", b"e"]
                .iter()
                .map(|s| s.to_vec())
                .collect::<Vec<_>>(),
            "node {id}"
        );
    }
}

#[test]
fn single_node_commits_alone() {
    let mut c = Cluster::new(1);
    let l = c.leader();
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose(b"x".to_vec())
        .expect("propose");
    c.settle();
    assert_eq!(c.applied[&1], vec![b"x".to_vec()]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .read_index(7)
        .expect("read");
    c.settle();
    assert_eq!(c.reads[&1], vec![ReadState { ctx: 7, index: 2 }]);
}

#[test]
fn isolated_leader_steps_down_and_rejoins() {
    let mut c = Cluster::new(5);
    let old = c.leader();
    c.isolate(old);
    c.tick(60);
    assert_ne!(c.nodes[&old].status().role, Role::Leader, "check-quorum");
    let leaders = c.leaders();
    assert_eq!(leaders.len(), 1);
    let new = leaders[0];
    assert_ne!(new, old);
    c.nodes
        .get_mut(&new)
        .expect("leader")
        .propose(b"after".to_vec())
        .expect("propose");
    c.settle();
    c.heal();
    c.tick(30);
    assert_eq!(
        c.leaders(),
        vec![new],
        "the rejoining node must not disrupt"
    );
    assert_eq!(
        c.applied[&old].last().map(Vec::as_slice),
        Some(&b"after"[..])
    );
}

#[test]
fn reads_need_a_quorum() {
    let mut c = Cluster::new(3);
    let l = c.leader();
    c.tick(2);
    for id in 1..=3 {
        if id != l {
            c.isolate(id);
        }
    }
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .read_index(1)
        .expect("read");
    c.tick(3);
    assert!(
        c.reads.get(&l).is_none_or(Vec::is_empty),
        "no quorum, no read"
    );
    c.heal();
    c.tick(3);
    assert_eq!(c.reads[&l].len(), 1);
}

#[test]
fn adds_and_removes_members() {
    let mut c = Cluster::new(3);
    let l = c.leader();
    c.tick(2);
    let p = |c: &mut Cluster, l: NodeId, d: &[u8]| {
        c.nodes
            .get_mut(&l)
            .expect("leader")
            .propose(d.to_vec())
            .expect("propose");
    };
    p(&mut c, l, b"1");
    c.settle();
    // Node 4 joins as a learner, then becomes a voter.
    c.add(4, MemStorage::new(Snapshot::default()));
    let mut m = Membership::voters(1..=3);
    m.learners.insert(4);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(m)
        .expect("learner");
    c.tick(5);
    assert_eq!(c.applied[&4], vec![b"1".to_vec()]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(Membership::voters(1..=4))
        .expect("promote");
    c.tick(5);
    // Remove the leader itself: it steps down once that commits.
    let rest: Vec<NodeId> = (1..=4).filter(|i| *i != l).collect();
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(Membership::voters(rest.clone()))
        .expect("remove");
    c.tick(5);
    c.down.insert(l);
    let nl = c.leader();
    assert!(rest.contains(&nl));
    p(&mut c, nl, b"2");
    c.tick(5);
    for id in rest {
        assert_eq!(
            c.applied[&id],
            vec![b"1".to_vec(), b"2".to_vec()],
            "node {id}"
        );
    }
}

#[test]
fn lagging_node_catches_up_from_a_snapshot() {
    let mut c = Cluster::new(3);
    let l = c.leader();
    let lag = (1..=3).find(|i| *i != l).expect("follower");
    c.isolate(lag);
    let mut all = Vec::new();
    for i in 0..20u8 {
        let d = vec![b'a' + i];
        all.push(d.clone());
        c.nodes
            .get_mut(&l)
            .expect("leader")
            .propose(d)
            .expect("propose");
        c.settle();
    }
    c.tick(2);
    // Compact everyone else past what the lagging node has.
    for id in 1..=3 {
        if id == lag {
            continue;
        }
        let r = c.nodes.get_mut(&id).expect("node");
        let applied = r.status().applied;
        let data = c.applied[&id].join(&b","[..]);
        r.compact(applied, data).expect("compact");
    }
    c.heal();
    c.tick(10);
    assert_eq!(c.applied[&lag], all);
    assert!(c.nodes[&lag].storage().snapshot_meta().index > 0);
}

#[test]
fn restart_keeps_term_vote_and_log() {
    let mut c = Cluster::new(3);
    let l = c.leader();
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose(b"k".to_vec())
        .expect("propose");
    c.tick(3);
    let f = (1..=3).find(|i| *i != l).expect("follower");
    let st = c.nodes[&f].storage().clone();
    let term = c.nodes[&f].status().term;
    c.add(f, st);
    let s = c.nodes[&f].status();
    assert_eq!(s.term, term);
    assert_eq!(s.last_index, 2); // the leader's no-op, then "k"
    c.tick(5);
    assert_eq!(c.applied[&f], vec![b"k".to_vec()]);
}

/// Figure 8 of the Raft paper, scripted. Node 1 leads term 1 and appends
/// entries nobody else gets; node 3 leads term 2 likewise; node 1 leads term
/// 3 and replicates its term-1 entries to node 2 (a majority) but dies
/// before its term-3 entry gets there; node 3 then wins term 4 and
/// overwrites them. A leader that counted replicas of term-1 entries as
/// committed would have applied entries that are then lost.
fn figure8(bug: bool) -> (u64, Result<(), RaftError>, Cluster) {
    let mut c = Cluster::new(3);
    for r in c.nodes.values_mut() {
        r.cfg.bugs.commit_old_terms = bug;
        r.cfg.max_append = 1;
    }
    let no_appends = |m: &Message| !matches!(m.body, Body::Append { .. } | Body::Heartbeat { .. });
    let campaign = |c: &mut Cluster, id: NodeId| {
        for _ in 0..100 {
            c.nodes.get_mut(&id).expect("node").tick().expect("tick");
            c.settle_if(no_appends);
            if c.nodes[&id].status().role == Role::Leader {
                return;
            }
        }
        panic!("node {id} could not win");
    };
    campaign(&mut c, 1);
    c.nodes
        .get_mut(&1)
        .expect("1")
        .propose(b"old".to_vec())
        .expect("p");
    c.settle_if(no_appends);
    c.down.insert(1);
    campaign(&mut c, 3); // term 2, with node 2's vote; its no-op stays local
    c.down.insert(3);
    c.down.remove(&1);
    campaign(&mut c, 1); // term 3, with node 2's vote
    // Replicate node 1's log to node 2, but never index 3 (the term-3 no-op).
    for _ in 0..20 {
        c.nodes.get_mut(&1).expect("1").tick().expect("tick");
        c.settle_if(|m| match &m.body {
            Body::Append { entries, .. } => entries.iter().all(|e| e.index < 3),
            _ => true,
        });
    }
    let committed_by_1 = c.nodes[&1].status().commit;
    c.down.insert(1);
    c.down.remove(&3);
    // Node 3 (last entry from term 2) wins term 4 and overwrites indexes 1-2.
    let mut result = Ok(());
    for _ in 0..200 {
        let r3 = c.nodes.get_mut(&3).expect("3").tick();
        let r2 = c.nodes.get_mut(&2).expect("2").tick();
        if let Err(e) = r3.and(r2) {
            result = Err(e);
            break;
        }
        let mut msgs = Vec::new();
        for id in [2, 3] {
            msgs.extend(
                c.nodes
                    .get_mut(&id)
                    .expect("n")
                    .ready()
                    .expect("ready")
                    .messages,
            );
        }
        for m in msgs {
            if !c.down.contains(&m.to)
                && let Err(e) = c.nodes.get_mut(&m.to).expect("n").step(m)
            {
                result = Err(e);
            }
        }
        if result.is_err() {
            break;
        }
    }
    (committed_by_1, result, c)
}

#[test]
fn figure8_old_term_entries_are_not_committed_by_counting() {
    let (committed, result, _) = figure8(false);
    assert_eq!(
        committed, 0,
        "nothing of term 1 may commit without the term-3 entry"
    );
    assert_eq!(result, Ok(()));
    // The injected bug commits them on node 1; node 3 then commits
    // different entries at the same indexes.
    let (committed, result, c) = figure8(true);
    assert!(committed >= 1, "the bug should commit old-term entries");
    assert_eq!(result, Ok(()));
    let n1 = c.nodes[&1].storage();
    let n3 = c.nodes[&3].storage();
    assert!(c.nodes[&3].status().commit >= 1);
    assert_ne!(
        n1.term(1),
        n3.term(1),
        "index 1 committed twice, differently"
    );
}

#[test]
fn joint_consensus_swaps_two_voters_atomically() {
    let mut c = Cluster::new(5);
    let l = c.leader();
    c.tick(2);
    // Swap two followers for two new nodes in one change.
    let others: Vec<NodeId> = (1..=5).filter(|i| *i != l).collect();
    let (out1, out2) = (others[0], others[1]);
    for id in [6, 7] {
        c.add(id, MemStorage::new(Snapshot::default()));
    }
    let mut m = Membership::voters(1..=5);
    m.learners.extend([6, 7]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(m)
        .expect("learners");
    c.tick(5);
    let mut target: BTreeSet<NodeId> = (1..=5).filter(|i| *i != out1 && *i != out2).collect();
    target.extend([6, 7]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(Membership::voters(target.clone()))
        .expect("swap");
    // Joint first: both old and new majorities are needed.
    assert!(c.nodes[&l].status().membership.is_joint());
    c.tick(5);
    let st = c.nodes[&l].status();
    assert!(
        !st.membership.is_joint(),
        "the leader leaves the joint configuration"
    );
    assert_eq!(st.membership.voters, target);
    // The swapped-out nodes can go; the group still commits.
    c.down.insert(out1);
    c.down.insert(out2);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose(b"after".to_vec())
        .expect("propose");
    c.tick(3);
    assert_eq!(c.applied[&6].last().map(Vec::as_slice), Some(&b"after"[..]));
}

#[test]
fn joint_configuration_needs_both_majorities() {
    let m = Membership {
        voters: BTreeSet::from([1, 4, 5]),
        outgoing: BTreeSet::from([1, 2, 3]),
        learners: BTreeSet::new(),
    };
    assert!(
        !m.has_quorum(|v| [1, 2, 3].contains(&v)),
        "old majority alone"
    );
    assert!(
        !m.has_quorum(|v| [1, 4, 5].contains(&v)),
        "new majority alone"
    );
    assert!(m.has_quorum(|v| [1, 2, 4].contains(&v)));
    assert_eq!(m.quorum_index(|v| [0, 9, 8, 0, 7, 6][v as usize]), 7);
}

#[test]
fn a_group_started_from_a_snapshot_elects_above_its_term() {
    let snap = Snapshot {
        meta: SnapshotMeta {
            index: 5,
            term: 5,
            membership: Membership::voters([1, 2, 3]),
        },
        data: Vec::new(),
    };
    let r = Raft::new(Config::new(1), MemStorage::new(snap), 0).expect("new");
    assert_eq!(r.status().term, 5, "never below the snapshot's term");
}

/// A leader that is only in the outgoing half of a joint configuration
/// appends the new configuration (which leaves it out), then loses its
/// followers before any of them gets it. Its log is now the longest one
/// the old majority needs, so it must be able to campaign: otherwise no
/// one can win the old majority and the group stalls for good.
#[test]
fn a_leader_removed_by_an_uncommitted_configuration_can_still_lead() {
    let mut c = Cluster::new(5);
    // Start from voters {1, 2, 3} and learners {4, 5}.
    let l = c.leader();
    c.tick(2);
    let mut m = Membership::voters(1..=3);
    m.learners.extend([4, 5]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(m)
        .expect("shrink");
    c.tick(5);
    let l = c.leader();
    assert!(l <= 3);
    let olds: Vec<NodeId> = (1..=3).filter(|i| *i != l).collect();
    let (keep, gone) = (olds[0], olds[1]);
    // Swap the leader and `gone` for 4 and 5, but never deliver the
    // final configuration from the leader.
    let target = Membership::voters([keep, 4, 5]);
    c.nodes
        .get_mut(&l)
        .expect("leader")
        .propose_membership(target.clone())
        .expect("swap");
    let leave = move |m: &Message| {
        !(m.from == l
            && matches!(&m.body, Body::Append { entries, .. } if entries.iter().any(|e| {
                matches!(&e.payload, Payload::Membership(c) if !c.is_joint())
            })))
    };
    c.settle_if(leave);
    let st = c.nodes[&l].status();
    assert_eq!(
        st.membership, target,
        "the leader appended the final configuration"
    );
    assert!(c.nodes[&keep].status().membership.is_joint());
    // The leader loses its followers and steps down; `gone` is lost.
    c.down.insert(gone);
    c.isolate(l);
    c.tick(30);
    c.heal();
    let mut ok = false;
    for _ in 0..300 {
        c.tick(1);
        let ls = c.leaders();
        if ls.len() == 1 && ls[0] != l {
            let st = c.nodes[&ls[0]].status();
            if st.membership == target {
                ok = true;
                break;
            }
        }
    }
    assert!(ok, "a leader of the new configuration emerges");
}
