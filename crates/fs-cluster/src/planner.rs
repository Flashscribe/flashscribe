//! Replica placement: where each range's voters should be.
//!
//! Pure functions, run by the directory's leader. They only choose
//! *targets*; each range's own leader moves toward its target one safe
//! step at a time (add a learner, promote it once caught up, then remove
//! a voter), so a placement decision can never take a range below quorum
//! by itself.
//!
//! Rules, in order:
//! 1. Replicas go on live nodes; a dead voter is replaced when a live node
//!    is available (and kept otherwise, so it can rejoin).
//! 2. Spread over racks: no two voters share a rack while an unused rack
//!    has a live node. With voters on distinct racks, losing a whole rack
//!    costs each range at most one voter.
//! 3. Keep existing replicas where the rules allow (moves copy data).
//! 4. Among equal choices, prefer the node holding the fewest voters.

use std::collections::{BTreeMap, BTreeSet};

use fs_raft::NodeId;

/// A node as the planner sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// Id.
    pub id: NodeId,
    /// Failure domain.
    pub rack: String,
    /// Heard from recently.
    pub alive: bool,
}

/// How many voters to aim for with `live` nodes: `replicas` if possible,
/// else the largest odd number available. An even count gains nothing (4
/// voters need 3, like 5) and makes a single rack holding half of them a
/// single point of failure.
pub fn voter_count(replicas: usize, live: usize) -> usize {
    let n = replicas.min(live.max(1));
    if n > 1 && n.is_multiple_of(2) {
        n - 1
    } else {
        n
    }
}

/// The voters a range should have, given its current voters.
///
/// `nodes` holds every node still worth considering: live ones, and dead
/// ones that may come back (nodes gone for long are left out by the
/// caller). `load` counts voters per node across ranges planned so far;
/// the chosen voters are added to it.
///
/// No rack gets more voters than the group can lose (`n - quorum`), so
/// losing any one rack keeps a majority. To respect that, a recently dead
/// voter is kept rather than replaced by a node in an already full rack:
/// a partition that only makes a rack look dead must not pile the voters
/// into the remaining racks. The cap is exceeded only when there is no
/// other way to reach the count (too few racks, or voters gone for good).
pub fn place(
    nodes: &[NodeInfo],
    current: &BTreeSet<NodeId>,
    replicas: usize,
    load: &mut BTreeMap<NodeId, usize>,
) -> BTreeSet<NodeId> {
    place_keeping(nodes, current, replicas, load, None)
}

/// [`place`], keeping `leader` among the voters when any current voter has
/// to go: a change that removes the leader costs an election, and after a
/// directory leader change liveness has to be learnt again (nodes count as
/// gone only after a full gone period under the new leader).
pub fn place_keeping(
    nodes: &[NodeInfo],
    current: &BTreeSet<NodeId>,
    replicas: usize,
    load: &mut BTreeMap<NodeId, usize>,
    leader: Option<NodeId>,
) -> BTreeSet<NodeId> {
    let by_id: BTreeMap<NodeId, &NodeInfo> = nodes.iter().map(|n| (n.id, n)).collect();
    let live: Vec<&NodeInfo> = nodes.iter().filter(|n| n.alive).collect();
    let dead_current: Vec<&NodeInfo> = current
        .iter()
        .filter_map(|id| by_id.get(id).copied())
        .filter(|n| !n.alive)
        .collect();
    let want = replicas.min((live.len() + dead_current.len()).max(1));
    let cap = (want - (want / 2 + 1)).max(1);
    // With fewer racks than replicas (one rack, say) no placement spreads
    // fully: a range may keep as many voters per rack as it has, so a dead
    // voter is replaced by a live node of its rack instead of kept until it
    // is gone for good. With enough racks the cap stays strict: a
    // partition that makes a whole rack look dead must not pile voters
    // into the others.
    let racks_known: BTreeSet<&str> = nodes.iter().map(|n| n.rack.as_str()).collect();
    let mut before: BTreeMap<&str, usize> = BTreeMap::new();
    for id in current {
        if let Some(n) = by_id.get(id) {
            *before.entry(n.rack.as_str()).or_default() += 1;
        }
    }
    let cap_of = |rack: &str| {
        if racks_known.len() < want {
            cap.max(before.get(rack).copied().unwrap_or(0))
        } else {
            cap
        }
    };
    let mut chosen: BTreeSet<NodeId> = BTreeSet::new();
    let mut used: BTreeMap<String, usize> = BTreeMap::new();
    let lo = |id: &NodeId, load: &BTreeMap<NodeId, usize>| load.get(id).copied().unwrap_or(0);

    // 1. Live current voters, within the rack cap.
    let mut keep: Vec<&NodeInfo> = current
        .iter()
        .filter_map(|id| by_id.get(id).copied())
        .filter(|n| n.alive)
        .collect();
    keep.sort_by_key(|n| (Some(n.id) != leader, lo(&n.id, load), n.id));
    for n in &keep {
        if chosen.len() < want && used.get(n.rack.as_str()).copied().unwrap_or(0) < cap_of(&n.rack)
        {
            chosen.insert(n.id);
            *used.entry(n.rack.clone()).or_default() += 1;
        }
    }
    // 2. Other live nodes, emptiest racks first, within the cap.
    let fill = |chosen: &mut BTreeSet<NodeId>,
                used: &mut BTreeMap<String, usize>,
                capped: bool,
                load: &BTreeMap<NodeId, usize>| {
        while chosen.len() < want {
            let pick = live
                .iter()
                .filter(|n| !chosen.contains(&n.id))
                .filter(|n| {
                    !capped || used.get(n.rack.as_str()).copied().unwrap_or(0) < cap_of(&n.rack)
                })
                .min_by_key(|n| {
                    (
                        used.get(n.rack.as_str()).copied().unwrap_or(0),
                        !current.contains(&n.id),
                        lo(&n.id, load),
                        n.id,
                    )
                });
            let Some(n) = pick else { break };
            chosen.insert(n.id);
            *used.entry(n.rack.clone()).or_default() += 1;
        }
    };
    fill(&mut chosen, &mut used, true, load);
    // 3. Recently dead voters, rather than break the cap: first those whose
    //    rack has room, then any.
    for capped in [true, false] {
        let mut dead: Vec<&&NodeInfo> = dead_current
            .iter()
            .filter(|n| !chosen.contains(&n.id))
            .collect();
        dead.sort_by_key(|n| (used.get(n.rack.as_str()).copied().unwrap_or(0), n.id));
        for n in dead {
            if chosen.len() < want
                && (!capped || used.get(n.rack.as_str()).copied().unwrap_or(0) < cap_of(&n.rack))
            {
                chosen.insert(n.id);
                *used.entry(n.rack.clone()).or_default() += 1;
            }
        }
    }
    // 4. Only then, beyond the cap (too few racks).
    fill(&mut chosen, &mut used, false, load);
    // Never an even count above 2: drop a dead voter if any, else the most
    // loaded live one.
    if chosen.len() > 2 && chosen.len().is_multiple_of(2) {
        let drop = chosen
            .iter()
            .copied()
            .find(|id| by_id.get(id).is_some_and(|n| !n.alive))
            .or_else(|| {
                chosen
                    .iter()
                    .copied()
                    .filter(|id| Some(*id) != leader)
                    .max_by_key(|id| (lo(id, load), !current.contains(id), *id))
            });
        if let Some(d) = drop {
            chosen.remove(&d);
        }
    }
    for id in &chosen {
        *load.entry(*id).or_default() += 1;
    }
    chosen
}

/// One load-balancing move, if voters are unevenly spread: a user range
/// (not the directory, range 0) whose voter on the most loaded live node
/// moves to the least loaded one, when that keeps the range's rack spread
/// (as many racks, no rack fuller than before or than the cap). Ranges in
/// `busy` (already changing) are left alone. A range whose leader is on the
/// donor moves last (moving a leader costs an election, and until the new
/// leader reports, the directory points at a node that no longer serves
/// the range). Returns the range and its new voters.
pub fn rebalance(
    nodes: &[NodeInfo],
    planned: &BTreeMap<crate::sm::RangeId, crate::sm::Target>,
    busy: &BTreeSet<crate::sm::RangeId>,
    leaders: &BTreeMap<crate::sm::RangeId, NodeId>,
) -> Option<(crate::sm::RangeId, BTreeSet<NodeId>)> {
    let rack: BTreeMap<NodeId, &str> = nodes.iter().map(|n| (n.id, n.rack.as_str())).collect();
    let mut load: BTreeMap<NodeId, usize> = nodes
        .iter()
        .filter(|n| n.alive)
        .map(|n| (n.id, 0))
        .collect();
    for t in planned.values() {
        for v in &t.voters {
            if let Some(l) = load.get_mut(v) {
                *l += 1;
            }
        }
    }
    let spread = |vs: &BTreeSet<NodeId>| {
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for v in vs {
            *per.entry(rack.get(v).copied().unwrap_or("")).or_default() += 1;
        }
        (per.len(), per.values().copied().max().unwrap_or(0))
    };
    // Heaviest first, lightest first; ties by id for determinism.
    let mut by_load: Vec<(usize, NodeId)> = load.iter().map(|(n, l)| (*l, *n)).collect();
    by_load.sort_unstable();
    let &(lo, _) = by_load.first()?;
    let &(hi, _) = by_load.last()?;
    if hi < lo + 2 {
        return None;
    }
    // Heaviest donors first, lightest receivers first; any pair at least
    // two apart helps (a rack-constrained pair may be the only option).
    for &(hl, heavy) in by_load.iter().rev() {
        for &(_, light) in by_load.iter().take_while(|(l, _)| *l + 2 <= hl) {
            let mut candidates: Vec<(&crate::sm::RangeId, &crate::sm::Target)> = planned
                .iter()
                .filter(|(r, _)| **r != 0 && !busy.contains(*r))
                .collect();
            candidates.sort_by_key(|(r, _)| leaders.get(*r) == Some(&heavy));
            for (range, t) in candidates {
                let vs = &t.voters;
                if !vs.contains(&heavy) || vs.contains(&light) {
                    continue;
                }
                let mut next = vs.clone();
                next.remove(&heavy);
                next.insert(light);
                let n = vs.len();
                let cap = (n - (n / 2 + 1)).max(1);
                let (racks_before, max_before) = spread(vs);
                let (racks_after, max_after) = spread(&next);
                if racks_after >= racks_before && max_after <= max_before.max(cap) {
                    return Some((*range, next));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nodes(spec: &[(u64, &str, bool)]) -> Vec<NodeInfo> {
        spec.iter()
            .map(|(id, rack, alive)| NodeInfo {
                id: *id,
                rack: (*rack).into(),
                alive: *alive,
            })
            .collect()
    }

    fn racks_of(n: &[NodeInfo], s: &BTreeSet<NodeId>) -> BTreeSet<String> {
        s.iter()
            .filter_map(|id| n.iter().find(|x| x.id == *id))
            .map(|x| x.rack.clone())
            .collect()
    }

    #[test]
    fn spreads_over_racks() {
        let n = nodes(&[
            (1, "a", true),
            (2, "a", true),
            (3, "b", true),
            (4, "b", true),
            (5, "c", true),
            (6, "c", true),
        ]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(t.len(), 3);
        assert_eq!(racks_of(&n, &t).len(), 3, "{t:?}");
        assert!(t.contains(&1) || t.contains(&2));
        assert!(t.contains(&3), "keeps what it can");
    }

    #[test]
    fn one_rack_replaces_a_dead_voter_with_a_live_node() {
        let n = nodes(&[(1, "", true), (2, "", false), (3, "", true), (4, "", true)]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(t, BTreeSet::from([1, 3, 4]));
        // Nothing dead: nothing moves.
        let n = nodes(&[(1, "", true), (2, "", true), (3, "", true), (4, "", true)]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(t, BTreeSet::from([1, 2, 3]));
    }

    #[test]
    fn a_rack_that_looks_dead_keeps_its_voters() {
        // Three racks known, rack b unreachable (perhaps a partition): its
        // voter stays rather than a second voter going into rack a or c.
        let n = nodes(&[
            (1, "a", true),
            (2, "b", false),
            (3, "c", true),
            (4, "a", true),
            (5, "c", true),
        ]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(t, BTreeSet::from([1, 2, 3]));
    }

    #[test]
    fn replaces_dead_voters_and_keeps_them_without_spare() {
        let n = nodes(&[
            (1, "a", true),
            (2, "b", false),
            (3, "c", true),
            (4, "b", true),
        ]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(t, BTreeSet::from([1, 3, 4]));
        let n = nodes(&[(1, "a", true), (2, "b", false), (3, "c", true)]);
        let t = place(&n, &BTreeSet::from([1, 2, 3]), 3, &mut BTreeMap::new());
        assert_eq!(
            t,
            BTreeSet::from([1, 2, 3]),
            "no replacement: keep the dead voter"
        );
    }

    #[test]
    fn after_losing_a_rack_spreads_over_the_rest() {
        // Rack a is gone for good: its nodes are no longer listed.
        let n = nodes(&[
            (3, "b", true),
            (4, "b", true),
            (5, "c", true),
            (6, "c", true),
        ]);
        let t = place(&n, &BTreeSet::from([1, 3, 5]), 3, &mut BTreeMap::new());
        assert_eq!(t.len(), 3);
        assert!(!t.contains(&1));
        assert_eq!(racks_of(&n, &t), BTreeSet::from(["b".into(), "c".into()]));
    }

    #[test]
    fn balances_load() {
        let n = nodes(&[
            (1, "a", true),
            (2, "a", true),
            (3, "b", true),
            (4, "b", true),
            (5, "c", true),
            (6, "c", true),
        ]);
        let mut load = BTreeMap::new();
        let mut counts: BTreeMap<NodeId, usize> = BTreeMap::new();
        for _ in 0..10 {
            for id in place(&n, &BTreeSet::new(), 3, &mut load) {
                *counts.entry(id).or_default() += 1;
            }
        }
        assert!(counts.values().all(|c| *c == 5), "{counts:?}");
    }

    #[test]
    fn a_rack_that_looks_dead_does_not_pile_voters_elsewhere() {
        // Rack b is unreachable (maybe a partition): replacing both its
        // voters would put 3 of 5 voters in rack c, and losing rack c would
        // then lose the majority. Keep them instead.
        let n = nodes(&[
            (1, "a", true),
            (2, "a", true),
            (3, "b", false),
            (4, "b", false),
            (5, "c", true),
            (6, "c", true),
            (7, "c", true),
        ]);
        let t = place(
            &n,
            &BTreeSet::from([1, 2, 3, 4, 5]),
            5,
            &mut BTreeMap::new(),
        );
        let in_c = t.iter().filter(|id| [5, 6, 7].contains(*id)).count();
        assert!(in_c <= 2, "{t:?}");
        assert_eq!(t.len(), 5);
    }

    #[test]
    fn keeps_the_dead_voter_whose_rack_has_room() {
        // Nodes 3 (rack b) and 6 (rack c) look dead; 4 (rack b) replaces
        // 3. Of the dead, keep 6: keeping 3 would put two voters in rack b.
        let n = nodes(&[
            (1, "a", true),
            (2, "a", true),
            (3, "b", false),
            (4, "b", true),
            (5, "c", false),
            (6, "c", false),
        ]);
        let t = place(&n, &BTreeSet::from([1, 3, 6]), 3, &mut BTreeMap::new());
        assert_eq!(racks_of(&n, &t).len(), 3, "{t:?}");
    }

    #[test]
    fn rebalance_moves_toward_new_nodes() {
        use crate::sm::Target;
        // Three ranges on nodes 1-3; nodes 4-6 just joined, one per rack.
        let n = nodes(&[
            (1, "a", true),
            (2, "b", true),
            (3, "c", true),
            (4, "a", true),
            (5, "b", true),
            (6, "c", true),
        ]);
        let mut planned: BTreeMap<u64, Target> = (1..=3)
            .map(|r| {
                (
                    r,
                    Target {
                        voters: BTreeSet::from([1, 2, 3]),
                        learners: BTreeSet::new(),
                    },
                )
            })
            .collect();
        let mut moves = 0;
        while let Some((r, v)) = rebalance(&n, &planned, &BTreeSet::new(), &BTreeMap::new()) {
            assert_eq!(racks_of(&n, &v).len(), 3, "rack spread kept: {v:?}");
            planned.get_mut(&r).expect("range").voters = v;
            moves += 1;
            assert!(moves < 20, "converges");
        }
        let mut load: BTreeMap<NodeId, usize> = BTreeMap::new();
        for t in planned.values() {
            for v in &t.voters {
                *load.entry(*v).or_default() += 1;
            }
        }
        let (lo, hi) = (load.values().min(), load.values().max());
        assert!(hi.zip(lo).is_some_and(|(h, l)| h - l <= 1), "{load:?}");
        assert_eq!(load.len(), 6, "new nodes got voters: {load:?}");
    }

    #[test]
    fn keeps_the_leader_when_voters_must_go() {
        // Five voters shrink to three on two racks: the leader (6) stays.
        let n = nodes(&[
            (3, "b", true),
            (4, "b", true),
            (5, "c", true),
            (6, "c", true),
        ]);
        let cur = BTreeSet::from([2, 3, 4, 5, 6]);
        let t = place_keeping(&n, &cur, 5, &mut BTreeMap::new(), Some(6));
        assert_eq!(t.len(), 3);
        assert!(t.contains(&6), "{t:?}");
    }

    #[test]
    fn voter_counts_are_odd() {
        assert_eq!(voter_count(5, 4), 3);
        assert_eq!(voter_count(5, 6), 5);
        assert_eq!(voter_count(3, 2), 1);
        assert_eq!(voter_count(3, 1), 1);
    }

    #[test]
    fn never_an_even_count_above_two() {
        let n = nodes(&[
            (1, "a", true),
            (2, "b", true),
            (3, "c", true),
            (4, "a", true),
        ]);
        let t = place(&n, &BTreeSet::from([1, 2, 3, 4]), 5, &mut BTreeMap::new());
        assert_eq!(t.len(), 3, "{t:?}");
    }
}
