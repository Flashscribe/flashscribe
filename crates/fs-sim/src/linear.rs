//! A linearizability checker for histories of register operations.
//!
//! The Wing–Gong search with Lowe's memoisation (as in Knossos and
//! Porcupine): walk the history in real-time order, try to linearize each
//! pending call at the current point, backtrack when a completed operation
//! cannot be placed before it returns, and never revisit a (set of
//! linearized operations, state) pair. Histories are checked one key at a
//! time, which is sound for independent registers.
//!
//! An operation whose outcome is unknown (the client timed out) has no
//! return: it may take effect at any point after its call, or never.
//!
//! Unknown operations make the search expensive: each is optional, so a
//! search can walk through every subset of them. Two orders of trying
//! candidates suit different histories. In time order, a read that saw an
//! unknown write's value is explained quickly. Trying completed operations
//! first suits a history where the unknown ones must not take effect: a
//! 3-voter Raft seed with 25 unknown writes on one key, whose completed read
//! returned nothing, did not finish in 20 minutes in time order. Both searches
//! are complete.
//! They run in turn with growing state budgets, and the first answer wins.
//! An unknown operation that would leave the value unchanged is never
//! applied: that only uses it up. Checking is NP-complete in general, so a
//! key whose searches both exceed [`MAX_STATES`] fails the check with a
//! "gave up" error instead of hanging.

use std::collections::{BTreeMap, HashSet};

/// A register operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// Set the value.
    Write(u64),
    /// Read the value.
    Read,
    /// Remove the value (reads return `None` again).
    Delete,
    /// Set to `new` if the value is `expect`.
    Cas {
        /// Required current value.
        expect: u64,
        /// Value to set.
        new: u64,
    },
}

/// What a completed operation returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ret {
    /// A write completed.
    Done,
    /// A read returned this (`None`: never written).
    Value(Option<u64>),
    /// Whether a compare-and-set applied.
    Swapped(bool),
}

/// One operation in a history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event {
    /// The register.
    pub key: u64,
    /// What was asked.
    pub op: Op,
    /// When it was called (a global, strictly increasing counter).
    pub call: u64,
    /// When it returned and with what; `None`: unknown outcome.
    pub ret: Option<(u64, Ret)>,
}

/// Applies `op` to `state`; `None` if `ret` is impossible from `state`.
fn step(state: Option<u64>, op: Op, ret: Option<Ret>) -> Option<Option<u64>> {
    match (op, ret) {
        (Op::Write(v), None | Some(Ret::Done)) => Some(Some(v)),
        (Op::Delete, None | Some(Ret::Done)) => Some(None),
        (Op::Read, None) => Some(state),
        (Op::Read, Some(Ret::Value(v))) => (v == state).then_some(state),
        (Op::Cas { expect, new }, None) => Some(if state == Some(expect) {
            Some(new)
        } else {
            state
        }),
        (Op::Cas { expect, new }, Some(Ret::Swapped(true))) => {
            (state == Some(expect)).then_some(Some(new))
        }
        (Op::Cas { expect, .. }, Some(Ret::Swapped(false))) => {
            (state != Some(expect)).then_some(state)
        }
        _ => None,
    }
}

/// Checks a whole history; on failure, names the key and the operations.
pub fn check(history: &[Event]) -> Result<(), String> {
    let mut by_key: BTreeMap<u64, Vec<Event>> = BTreeMap::new();
    for e in history {
        if e.op == Op::Read && e.ret.is_none() {
            continue; // an unanswered read tells nothing
        }
        by_key.entry(e.key).or_default().push(*e);
    }
    for (key, ops) in by_key {
        let verdict = check_key(&ops);
        if verdict != Verdict::Linearizable {
            let mut lines: Vec<String> = ops
                .iter()
                .map(|e| match e.ret {
                    Some((t, r)) => format!("  [{}..{}] {:?} -> {:?}", e.call, t, e.op, r),
                    None => format!("  [{}..] {:?} -> ?", e.call, e.op),
                })
                .collect();
            if lines.len() > 40 {
                let n = lines.len();
                lines.drain(..n - 40);
                lines.insert(0, format!("  ... ({} earlier operations)", n - 40));
            }
            let what = match verdict {
                Verdict::GaveUp(n) => format!(
                    "linearizability check of key {key} gave up after {n} states \
                     ({} operations, {} with unknown outcome); not known to be wrong, \
                     but not checked",
                    ops.len(),
                    ops.iter().filter(|e| e.ret.is_none()).count()
                ),
                _ => format!("history of key {key} is not linearizable"),
            };
            return Err(format!("{what}:\n{}", lines.join("\n")));
        }
    }
    Ok(())
}

/// The most (linearized operations, state) pairs one key's search may
/// visit before it gives up (each costs about 100 bytes).
pub const MAX_STATES: usize = 1_000_000;

/// The outcome of checking one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Linearizable,
    NotLinearizable,
    /// The search visited this many states without an answer.
    GaveUp(usize),
}

/// One level of the depth-first search.
struct Frame {
    /// Operations that may be linearized here, in the order to try them.
    cands: Vec<usize>,
    /// The next candidate to try.
    next: usize,
    /// The register's state at this level.
    state: Option<u64>,
    /// The operation linearized to reach the level below, if any.
    took: Option<usize>,
}

fn check_key(ops: &[Event]) -> Verdict {
    // See the module docs: both orders in turn, with growing budgets.
    let mut budget = 10_000;
    loop {
        for completed_first in [false, true] {
            match check_key_with(ops, budget, completed_first) {
                Verdict::GaveUp(_) => {}
                answer => return answer,
            }
        }
        if budget >= MAX_STATES {
            return Verdict::GaveUp(budget);
        }
        budget = (budget * 10).min(MAX_STATES);
    }
}

fn check_key_with(ops: &[Event], max_states: usize, completed_first: bool) -> Verdict {
    let words = ops.len().div_ceil(64);
    let is_set = |set: &[u64], i: usize| set[i / 64] & (1 << (i % 64)) != 0;
    // The order candidates are tried in: see the module docs.
    let mut order: Vec<usize> = (0..ops.len()).collect();
    if completed_first {
        order.sort_by_key(|&i| (ops[i].ret.is_none(), ops[i].call));
    } else {
        order.sort_by_key(|&i| ops[i].call);
    }

    // Operations that may be linearized next: not yet linearized, and
    // called before the earliest return still to be placed (an operation
    // cannot take effect before it is called, nor a completed one after
    // it returned).
    let candidates = |set: &[u64]| -> Vec<usize> {
        let deadline = (0..ops.len())
            .filter(|&i| !is_set(set, i))
            .filter_map(|i| ops[i].ret.map(|(t, _)| t))
            .min()
            .unwrap_or(u64::MAX);
        order
            .iter()
            .copied()
            .filter(|&i| !is_set(set, i) && ops[i].call < deadline)
            .collect()
    };

    let mut linearized = vec![0u64; words];
    let mut completed_left = ops.iter().filter(|e| e.ret.is_some()).count();
    if completed_left == 0 {
        return Verdict::Linearizable;
    }
    let mut cache: HashSet<(Vec<u64>, Option<u64>)> = HashSet::new();
    let mut stack = vec![Frame {
        cands: candidates(&linearized),
        next: 0,
        state: None,
        took: None,
    }];
    while let Some(top) = stack.last_mut() {
        let Some(&op) = top.cands.get(top.next) else {
            // Nothing left to try at this level: undo the step into it.
            stack.pop();
            if let Some(parent) = stack.last_mut()
                && let Some(op) = parent.took.take()
            {
                linearized[op / 64] &= !(1 << (op % 64));
                if ops[op].ret.is_some() {
                    completed_left += 1;
                }
            }
            continue;
        };
        top.next += 1;
        let e = &ops[op];
        let Some(next_state) = step(top.state, e.op, e.ret.map(|(_, r)| r)) else {
            continue;
        };
        if e.ret.is_none() && next_state == top.state {
            continue; // an unknown operation with no effect: never useful
        }
        linearized[op / 64] |= 1 << (op % 64);
        if !cache.insert((linearized.clone(), next_state)) {
            linearized[op / 64] &= !(1 << (op % 64));
            continue;
        }
        if cache.len() > max_states {
            return Verdict::GaveUp(cache.len());
        }
        if e.ret.is_some() {
            completed_left -= 1;
            if completed_left == 0 {
                return Verdict::Linearizable;
            }
        }
        top.took = Some(op);
        let cands = candidates(&linearized);
        stack.push(Frame {
            cands,
            next: 0,
            state: next_state,
            took: None,
        });
    }
    Verdict::NotLinearizable
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(op: Op, call: u64, ret: Option<(u64, Ret)>) -> Event {
        Event {
            key: 1,
            op,
            call,
            ret,
        }
    }

    #[test]
    fn sequential_history_is_linearizable() {
        let h = [
            ev(Op::Write(1), 1, Some((2, Ret::Done))),
            ev(Op::Read, 3, Some((4, Ret::Value(Some(1))))),
            ev(
                Op::Cas { expect: 1, new: 2 },
                5,
                Some((6, Ret::Swapped(true))),
            ),
            ev(Op::Read, 7, Some((8, Ret::Value(Some(2))))),
        ];
        assert!(check(&h).is_ok());
    }

    #[test]
    fn stale_read_is_caught() {
        let h = [
            ev(Op::Write(1), 1, Some((2, Ret::Done))),
            ev(Op::Write(2), 3, Some((4, Ret::Done))),
            ev(Op::Read, 5, Some((6, Ret::Value(Some(1))))),
        ];
        assert!(check(&h).is_err());
    }

    #[test]
    fn concurrent_operations_may_reorder() {
        // The read overlaps the second write, so it may see either value.
        for seen in [1, 2] {
            let h = [
                ev(Op::Write(1), 1, Some((2, Ret::Done))),
                ev(Op::Write(2), 3, Some((6, Ret::Done))),
                ev(Op::Read, 4, Some((5, Ret::Value(Some(seen))))),
            ];
            assert!(check(&h).is_ok(), "saw {seen}");
        }
    }

    #[test]
    fn unknown_writes_may_or_may_not_happen() {
        let took = [
            ev(Op::Write(1), 1, None),
            ev(Op::Read, 2, Some((3, Ret::Value(Some(1))))),
        ];
        assert!(check(&took).is_ok());
        let never = [
            ev(Op::Write(1), 1, None),
            ev(Op::Read, 2, Some((3, Ret::Value(None)))),
        ];
        assert!(check(&never).is_ok());
        // But not both, in that order: once seen, it cannot un-happen.
        let flip = [
            ev(Op::Write(1), 1, None),
            ev(Op::Read, 2, Some((3, Ret::Value(Some(1))))),
            ev(Op::Read, 4, Some((5, Ret::Value(None)))),
        ];
        assert!(check(&flip).is_err());
    }

    #[test]
    fn lost_acknowledged_write_is_caught() {
        let h = [
            ev(Op::Write(1), 1, Some((2, Ret::Done))),
            ev(Op::Write(2), 3, Some((4, Ret::Done))),
            ev(Op::Read, 10, Some((11, Ret::Value(Some(1))))),
        ];
        assert!(check(&h).is_err());
        let cas = [
            ev(Op::Write(1), 1, Some((2, Ret::Done))),
            ev(
                Op::Cas { expect: 1, new: 3 },
                3,
                Some((4, Ret::Swapped(false))),
            ),
        ];
        assert!(check(&cas).is_err());
    }

    /// Brute force: some subset of the unknown operations, in some order
    /// that respects real time, explains every completed result.
    fn brute(ops: &[Event]) -> bool {
        let unknown: Vec<usize> = (0..ops.len()).filter(|&i| ops[i].ret.is_none()).collect();
        let completed: Vec<usize> = (0..ops.len()).filter(|&i| ops[i].ret.is_some()).collect();
        // `a` must come before `b` if `a` returned before `b` was called.
        let before = |a: usize, b: usize| ops[a].ret.is_some_and(|(t, _)| t < ops[b].call);
        fn orders(
            ops: &[Event],
            left: &mut Vec<usize>,
            done: &mut Vec<usize>,
            before: &dyn Fn(usize, usize) -> bool,
        ) -> bool {
            if left.is_empty() {
                let mut state = None;
                return done.iter().all(|&i| {
                    match step(state, ops[i].op, ops[i].ret.map(|(_, r)| r)) {
                        Some(s) => {
                            state = s;
                            true
                        }
                        None => false,
                    }
                });
            }
            for k in 0..left.len() {
                let i = left[k];
                // Nothing still to place may have to come before `i`.
                if left.iter().any(|&j| j != i && before(j, i)) {
                    continue;
                }
                left.remove(k);
                done.push(i);
                let ok = orders(ops, left, done, before);
                done.pop();
                left.insert(k, i);
                if ok {
                    return true;
                }
            }
            false
        }
        (0..1u32 << unknown.len()).any(|mask| {
            let mut left: Vec<usize> = completed.clone();
            left.extend(
                unknown
                    .iter()
                    .enumerate()
                    .filter(|(b, _)| mask & (1 << b) != 0)
                    .map(|(_, &i)| i),
            );
            orders(ops, &mut left, &mut Vec::new(), &before)
        })
    }

    #[test]
    fn agrees_with_brute_force_on_random_histories() {
        // xorshift: deterministic, no dependencies.
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let (mut yes, mut no) = (0, 0);
        for _ in 0..20_000 {
            let n = 1 + next(7) as usize;
            let mut h = Vec::new();
            for _ in 0..n {
                let call = next(20);
                let v = 1 + next(3);
                let op = match next(4) {
                    0 => Op::Write(v),
                    1 => Op::Read,
                    2 => Op::Delete,
                    _ => Op::Cas {
                        expect: 1 + next(3),
                        new: v,
                    },
                };
                let ret = if next(3) == 0 {
                    None
                } else {
                    let r = match op {
                        Op::Read => Ret::Value((next(4) > 0).then(|| next(4))),
                        Op::Cas { .. } => Ret::Swapped(next(2) == 0),
                        _ => Ret::Done,
                    };
                    Some((call + 1 + next(6), r))
                };
                h.push((call, op, ret));
            }
            // Distinct, strictly increasing event times, as the simulators
            // record them.
            let mut times: Vec<(u64, usize, bool)> = Vec::new();
            for (i, (c, _, r)) in h.iter().enumerate() {
                times.push((*c, i, false));
                if let Some((t, _)) = r {
                    times.push((*t, i, true));
                }
            }
            times.sort();
            let mut call = vec![0; n];
            let mut ret = vec![0; n];
            for (k, (_, i, is_ret)) in times.iter().enumerate() {
                if *is_ret {
                    ret[*i] = k as u64 + 1;
                } else {
                    call[*i] = k as u64 + 1;
                }
            }
            let ops: Vec<Event> = h
                .iter()
                .enumerate()
                .map(|(i, (_, op, r))| Event {
                    key: 1,
                    op: *op,
                    call: call[i],
                    ret: r.map(|(_, x)| (ret[i], x)),
                })
                // As `check` does: an unanswered read tells nothing.
                .filter(|e| !(e.op == Op::Read && e.ret.is_none()))
                .collect();
            let want = brute(&ops);
            assert_eq!(check(&ops).is_ok(), want, "{ops:#?}");
            if want { yes += 1 } else { no += 1 }
        }
        assert!(yes > 1000 && no > 1000, "{yes} linearizable, {no} not");
    }

    /// The 3-voter Raft seed 124004598, key 3: 25 unknown writes and
    /// compare-and-sets, and a completed read that saw nothing. Searching in
    /// time order alone did not finish in 20 minutes.
    #[test]
    fn many_unknown_writes_and_an_empty_read() {
        let w = |v, call| ev(Op::Write(v), call, None);
        let cas = |expect, new, call| ev(Op::Cas { expect, new }, call, None);
        let h = [
            w(3, 2),
            cas(2, 4, 3),
            w(5, 4),
            cas(2, 7, 7),
            w(9, 9),
            w(10, 10),
            w(13, 15),
            w(14, 17),
            cas(5, 17, 23),
            w(18, 26),
            w(19, 27),
            w(23, 34),
            cas(18, 24, 35),
            w(25, 36),
            cas(2, 30, 41),
            cas(11, 31, 43),
            w(34, 47),
            w(38, 51),
            w(39, 52),
            ev(
                Op::Cas {
                    expect: 14,
                    new: 40,
                },
                53,
                Some((58, Ret::Swapped(false))),
            ),
            w(41, 54),
            cas(22, 58, 96),
            w(59, 97),
            w(60, 99),
            w(63, 104),
            cas(14, 64, 107),
            ev(Op::Read, 108, Some((111, Ret::Value(None)))),
            ev(
                Op::Cas {
                    expect: 34,
                    new: 65,
                },
                109,
                Some((110, Ret::Swapped(false))),
            ),
        ];
        assert!(check(&h).is_ok());
    }
}
