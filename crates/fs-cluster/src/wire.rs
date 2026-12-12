//! The node-to-node wire format: envelopes in a small explicit binary
//! encoding (no serde, so the format is visible here and never changes
//! because a dependency did). A batch is what one HTTP request carries.

use fs_raft::{Body, Entry, Membership, Message, Payload, Snapshot, SnapshotMeta};

use crate::codec::{Dec, DecResult, Enc};
use crate::sm::{
    DirEntry, Directory, LockState, Out, RangeDesc, Read, Target, decode_cmd, encode_cmd,
};
use crate::store::{Envelope, Op, Reply, Request, Response, Wire};

const VERSION: u64 = 1;

/// Encodes envelopes for one request.
pub fn encode_batch(envs: &[Envelope]) -> Vec<u8> {
    let mut e = Enc::default();
    e.u64(VERSION).u64(envs.len() as u64);
    for env in envs {
        let mut one = Enc::default();
        encode_envelope(&mut one, env);
        e.bytes(&one.0);
    }
    e.0
}

/// Decodes [`encode_batch`].
pub fn decode_batch(b: &[u8]) -> DecResult<Vec<Envelope>> {
    let mut d = Dec(b);
    if d.u64()? != VERSION {
        return Err("unknown wire version".into());
    }
    let n = d.u64()?;
    let mut out = Vec::new();
    for _ in 0..n {
        let one = d.bytes()?;
        match decode_envelope(&mut Dec(&one)) {
            Ok(env) => out.push(env),
            // A kind from a newer version: skip it, keep the rest.
            Err(e) if e.starts_with(UNKNOWN_KIND) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

const UNKNOWN_KIND: &str = "unknown envelope kind";

fn flag(b: bool) -> u64 {
    u64::from(b)
}

fn encode_envelope(e: &mut Enc, env: &Envelope) {
    e.u64(env.from).u64(env.to);
    match &env.body {
        Wire::Raft { range, msg } => {
            e.u64(0).u64(*range);
            encode_message(e, msg);
        }
        Wire::Heartbeat { echo } => {
            e.u64(1).u64(flag(*echo));
        }
        Wire::Request(r) => {
            e.u64(2).u64(r.client).u64(r.op_id);
            encode_op(e, &r.op);
        }
        Wire::Response(r) => {
            e.u64(3).u64(r.client).u64(r.op_id);
            encode_reply(e, &r.reply);
        }
        Wire::Leaving { ticks } => {
            e.u64(4).u64(*ticks);
        }
        Wire::Quiesce { range, term, last } => {
            e.u64(5).u64(*range).u64(*term).u64(*last);
        }
    }
}

fn decode_envelope(d: &mut Dec<'_>) -> DecResult<Envelope> {
    let (from, to) = (d.u64()?, d.u64()?);
    let body = match d.u64()? {
        0 => Wire::Raft {
            range: d.u64()?,
            msg: decode_message(d)?,
        },
        1 => Wire::Heartbeat {
            echo: d.u64()? != 0,
        },
        2 => Wire::Request(Request {
            client: d.u64()?,
            op_id: d.u64()?,
            op: decode_op(d)?,
        }),
        3 => Wire::Response(Response {
            client: d.u64()?,
            op_id: d.u64()?,
            reply: decode_reply(d)?,
        }),
        4 => Wire::Leaving { ticks: d.u64()? },
        5 => Wire::Quiesce {
            range: d.u64()?,
            term: d.u64()?,
            last: d.u64()?,
        },
        k => return Err(format!("{UNKNOWN_KIND} {k}")),
    };
    Ok(Envelope { from, to, body })
}

fn encode_membership(e: &mut Enc, m: &Membership) {
    e.set(&m.voters).set(&m.learners).set(&m.outgoing);
}

fn decode_membership(d: &mut Dec<'_>) -> DecResult<Membership> {
    Ok(Membership {
        voters: d.set()?,
        learners: d.set()?,
        outgoing: d.set()?,
    })
}

fn encode_message(e: &mut Enc, m: &Message) {
    e.u64(m.from).u64(m.to).u64(m.term);
    match &m.body {
        Body::PreVote {
            last_index,
            last_term,
        } => e.u64(0).u64(*last_index).u64(*last_term),
        Body::PreVoteResp { granted } => e.u64(1).u64(flag(*granted)),
        Body::Vote {
            last_index,
            last_term,
        } => e.u64(2).u64(*last_index).u64(*last_term),
        Body::VoteResp { granted } => e.u64(3).u64(flag(*granted)),
        Body::Append {
            prev_index,
            prev_term,
            entries,
            commit,
        } => {
            e.u64(4).u64(*prev_index).u64(*prev_term).u64(*commit);
            e.u64(entries.len() as u64);
            for en in entries {
                e.u64(en.index).u64(en.term);
                match &en.payload {
                    Payload::Noop => {
                        e.u64(0);
                    }
                    Payload::Command(c) => {
                        e.u64(1).bytes(c);
                    }
                    Payload::Membership(m) => {
                        e.u64(2);
                        encode_membership(e, m);
                    }
                }
            }
            e
        }
        Body::AppendResp {
            reject,
            index,
            hint,
        } => e.u64(5).u64(flag(*reject)).u64(*index).u64(*hint),
        Body::Heartbeat { commit, read_seq } => e.u64(6).u64(*commit).u64(*read_seq),
        Body::HeartbeatResp { read_seq } => e.u64(7).u64(*read_seq),
        Body::Snapshot(s) => {
            e.u64(8).u64(s.meta.index).u64(s.meta.term);
            encode_membership(e, &s.meta.membership);
            e.bytes(&s.data)
        }
    };
}

fn decode_message(d: &mut Dec<'_>) -> DecResult<Message> {
    let (from, to, term) = (d.u64()?, d.u64()?, d.u64()?);
    let body = match d.u64()? {
        0 => Body::PreVote {
            last_index: d.u64()?,
            last_term: d.u64()?,
        },
        1 => Body::PreVoteResp {
            granted: d.u64()? != 0,
        },
        2 => Body::Vote {
            last_index: d.u64()?,
            last_term: d.u64()?,
        },
        3 => Body::VoteResp {
            granted: d.u64()? != 0,
        },
        4 => {
            let (prev_index, prev_term, commit) = (d.u64()?, d.u64()?, d.u64()?);
            let mut entries = Vec::new();
            for _ in 0..d.u64()? {
                let (index, term) = (d.u64()?, d.u64()?);
                let payload = match d.u64()? {
                    0 => Payload::Noop,
                    1 => Payload::Command(d.bytes()?),
                    2 => Payload::Membership(decode_membership(d)?),
                    k => return Err(format!("unknown payload {k}")),
                };
                entries.push(Entry {
                    index,
                    term,
                    payload,
                });
            }
            Body::Append {
                prev_index,
                prev_term,
                entries,
                commit,
            }
        }
        5 => Body::AppendResp {
            reject: d.u64()? != 0,
            index: d.u64()?,
            hint: d.u64()?,
        },
        6 => Body::Heartbeat {
            commit: d.u64()?,
            read_seq: d.u64()?,
        },
        7 => Body::HeartbeatResp { read_seq: d.u64()? },
        8 => Body::Snapshot(Snapshot {
            meta: SnapshotMeta {
                index: d.u64()?,
                term: d.u64()?,
                membership: decode_membership(d)?,
            },
            data: d.bytes()?,
        }),
        k => return Err(format!("unknown message kind {k}")),
    };
    Ok(Message {
        from,
        to,
        term,
        body,
    })
}

fn encode_read(e: &mut Enc, r: &Read) {
    match r {
        Read::Get { key } => e.u64(0).bytes(key),
        Read::Scan { start, end, limit } => {
            e.u64(1).bytes(start).opt(end.as_deref()).u64(*limit as u64)
        }
        Read::Locate { key } => e.u64(2).bytes(key),
        Read::Directory => e.u64(3),
    };
}

fn decode_read(d: &mut Dec<'_>) -> DecResult<Read> {
    Ok(match d.u64()? {
        0 => Read::Get { key: d.bytes()? },
        1 => Read::Scan {
            start: d.bytes()?,
            end: d.opt()?,
            limit: usize::try_from(d.u64()?).map_err(|_| "bad limit")?,
        },
        2 => Read::Locate { key: d.bytes()? },
        3 => Read::Directory,
        k => return Err(format!("unknown read {k}")),
    })
}

fn encode_op(e: &mut Enc, op: &Op) {
    match op {
        Op::Write(c) => {
            e.u64(0).bytes(&encode_cmd(None, c));
        }
        Op::Read(r) => {
            e.u64(1);
            encode_read(e, r);
        }
        Op::Join {
            token,
            node,
            rack,
            addr,
            now_ms,
        } => {
            e.u64(2)
                .bytes(token.as_bytes())
                .u64(*node)
                .bytes(rack.as_bytes())
                .bytes(addr.as_bytes())
                .u64(*now_ms);
        }
    }
}

fn text(d: &mut Dec<'_>) -> DecResult<String> {
    String::from_utf8(d.bytes()?).map_err(|_| "bad utf-8".into())
}

fn decode_op(d: &mut Dec<'_>) -> DecResult<Op> {
    Ok(match d.u64()? {
        0 => Op::Write(decode_cmd(&d.bytes()?)?.1),
        1 => Op::Read(decode_read(d)?),
        2 => Op::Join {
            token: text(d)?,
            node: d.u64()?,
            rack: text(d)?,
            addr: text(d)?,
            now_ms: d.u64()?,
        },
        k => return Err(format!("unknown op {k}")),
    })
}

fn encode_entry_opt(e: &mut Enc, x: Option<&DirEntry>) {
    match x {
        Some(x) => {
            e.u64(1);
            x.encode(e);
        }
        None => {
            e.u64(0);
        }
    }
}

fn decode_entry_opt(d: &mut Dec<'_>) -> DecResult<Option<DirEntry>> {
    Ok(match d.u64()? {
        0 => None,
        _ => Some(DirEntry::decode(d)?),
    })
}

fn encode_reply(e: &mut Enc, r: &Reply) {
    match r {
        Reply::Ok(o) => {
            e.u64(0);
            encode_out(e, o);
        }
        Reply::NotLeader {
            range,
            leader,
            voters,
        } => {
            e.u64(1).u64(*range).u64(leader.unwrap_or(0)).set(voters);
        }
        Reply::Route(x) => {
            e.u64(2);
            encode_entry_opt(e, x.as_ref());
        }
        Reply::Retry(m) => {
            e.u64(3).bytes(m.as_bytes());
        }
        Reply::Refused(m) => {
            e.u64(4).bytes(m.as_bytes());
        }
    }
}

fn decode_reply(d: &mut Dec<'_>) -> DecResult<Reply> {
    Ok(match d.u64()? {
        0 => Reply::Ok(decode_out(d)?),
        1 => Reply::NotLeader {
            range: d.u64()?,
            leader: Some(d.u64()?).filter(|l| *l != 0),
            voters: d.set()?,
        },
        2 => Reply::Route(decode_entry_opt(d)?),
        3 => Reply::Retry(text(d)?),
        4 => Reply::Refused(text(d)?),
        k => return Err(format!("unknown reply {k}")),
    })
}

fn encode_directory(e: &mut Enc, dir: &Directory) {
    e.u64(dir.ranges.len() as u64);
    for x in dir.ranges.values() {
        x.encode(e);
    }
    e.u64(dir.targets.len() as u64);
    for (r, t) in &dir.targets {
        e.u64(*r).set(&t.voters).set(&t.learners);
    }
    e.u64(dir.nodes.len() as u64);
    for (n, rack) in &dir.nodes {
        e.u64(*n).bytes(rack.as_bytes());
    }
    e.u64(dir.addrs.len() as u64);
    for (n, a) in &dir.addrs {
        e.u64(*n).bytes(a.as_bytes());
    }
    // The join secret never travels in replies.
    e.bytes(dir.cluster.as_bytes());
}

fn decode_directory(d: &mut Dec<'_>) -> DecResult<Directory> {
    let mut dir = Directory::default();
    for _ in 0..d.u64()? {
        let x = DirEntry::decode(d)?;
        dir.ranges.insert(x.desc.id, x);
    }
    for _ in 0..d.u64()? {
        let r = d.u64()?;
        dir.targets.insert(
            r,
            Target {
                voters: d.set()?,
                learners: d.set()?,
            },
        );
    }
    for _ in 0..d.u64()? {
        let n = d.u64()?;
        dir.nodes.insert(n, text(d)?);
    }
    for _ in 0..d.u64()? {
        let n = d.u64()?;
        dir.addrs.insert(n, text(d)?);
    }
    dir.cluster = text(d)?;
    Ok(dir)
}

fn encode_out(e: &mut Enc, o: &Out) {
    match o {
        Out::Done => {
            e.u64(0);
        }
        Out::Value(v) => {
            e.u64(1).opt(v.as_deref());
        }
        Out::Swapped(b) => {
            e.u64(2).u64(flag(*b));
        }
        Out::Rows(rows, next) => {
            e.u64(3).u64(rows.len() as u64);
            for (k, v) in rows {
                e.bytes(k).bytes(v);
            }
            e.opt(next.as_deref());
        }
        Out::Located(x) => {
            e.u64(4);
            encode_entry_opt(e, x.as_ref());
        }
        Out::Directory(dir) => {
            e.u64(5);
            encode_directory(e, dir);
        }
        Out::Lock { granted, state } => {
            e.u64(6)
                .u64(flag(*granted))
                .u64(state.owner)
                .u64(state.expires)
                .u64(state.token);
        }
        Out::WrongRange(desc) => {
            e.u64(7);
            desc.encode(e);
        }
        Out::Invalid(m) => {
            e.u64(8).bytes(m.as_bytes());
        }
    }
}

fn decode_out(d: &mut Dec<'_>) -> DecResult<Out> {
    Ok(match d.u64()? {
        0 => Out::Done,
        1 => Out::Value(d.opt()?),
        2 => Out::Swapped(d.u64()? != 0),
        3 => {
            let mut rows = Vec::new();
            for _ in 0..d.u64()? {
                rows.push((d.bytes()?, d.bytes()?));
            }
            Out::Rows(rows, d.opt()?)
        }
        4 => Out::Located(decode_entry_opt(d)?),
        5 => Out::Directory(Box::new(decode_directory(d)?)),
        6 => Out::Lock {
            granted: d.u64()? != 0,
            state: LockState {
                owner: d.u64()?,
                expires: d.u64()?,
                token: d.u64()?,
            },
        },
        7 => Out::WrongRange(RangeDesc::decode(d)?),
        8 => Out::Invalid(text(d)?),
        k => return Err(format!("unknown result {k}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sm::Cmd;
    use std::collections::{BTreeMap, BTreeSet};

    fn round_trip(envs: Vec<Envelope>) {
        let b = encode_batch(&envs);
        assert_eq!(decode_batch(&b).expect("decode"), envs);
    }

    #[test]
    fn envelopes_round_trip() {
        let m = Membership {
            voters: BTreeSet::from([1, 2]),
            learners: BTreeSet::from([3]),
            outgoing: BTreeSet::from([4]),
        };
        let raft = |body| Wire::Raft {
            range: 9,
            msg: Message {
                from: 1,
                to: 2,
                term: 7,
                body,
            },
        };
        let env = |body| Envelope {
            from: 5,
            to: 6,
            body,
        };
        round_trip(vec![
            env(raft(Body::PreVote {
                last_index: 3,
                last_term: 2,
            })),
            env(raft(Body::VoteResp { granted: true })),
            env(raft(Body::Append {
                prev_index: 4,
                prev_term: 3,
                commit: 2,
                entries: vec![
                    Entry {
                        index: 5,
                        term: 7,
                        payload: Payload::Noop,
                    },
                    Entry {
                        index: 6,
                        term: 7,
                        payload: Payload::Command(vec![1, 2, 3]),
                    },
                    Entry {
                        index: 7,
                        term: 7,
                        payload: Payload::Membership(m.clone()),
                    },
                ],
            })),
            env(raft(Body::Snapshot(Snapshot {
                meta: SnapshotMeta {
                    index: 9,
                    term: 8,
                    membership: m,
                },
                data: vec![9; 100],
            }))),
            env(Wire::Heartbeat { echo: true }),
            env(Wire::Leaving { ticks: 12_000 }),
            env(Wire::Quiesce {
                range: 7,
                term: 3,
                last: 99,
            }),
            env(Wire::Request(Request {
                client: 11,
                op_id: 12,
                op: Op::Write(Cmd::Cas {
                    key: b"k".to_vec(),
                    expect: None,
                    value: Some(b"v".to_vec()),
                }),
            })),
            env(Wire::Request(Request {
                client: 11,
                op_id: 13,
                op: Op::Join {
                    token: "t".into(),
                    node: 4,
                    rack: "r".into(),
                    addr: "https://n4:9000".into(),
                    now_ms: 5,
                },
            })),
            env(Wire::Response(Response {
                client: 11,
                op_id: 12,
                reply: Reply::Ok(Out::Rows(
                    vec![(b"a".to_vec(), b"1".to_vec())],
                    Some(b"b".to_vec()),
                )),
            })),
            env(Wire::Response(Response {
                client: 11,
                op_id: 14,
                reply: Reply::Ok(Out::Directory(Box::new(Directory {
                    nodes: BTreeMap::from([(1, "rack0".into())]),
                    addrs: BTreeMap::from([(1, "https://a".into())]),
                    cluster: "c".into(),
                    ..Directory::default()
                }))),
            })),
            env(Wire::Response(Response {
                client: 11,
                op_id: 15,
                reply: Reply::NotLeader {
                    range: 3,
                    leader: Some(2),
                    voters: BTreeSet::from([1, 2]),
                },
            })),
        ]);
    }

    #[test]
    fn an_unknown_kind_is_skipped_not_the_batch() {
        let hb = Envelope {
            from: 1,
            to: 2,
            body: Wire::Heartbeat { echo: false },
        };
        let mut e = Enc::default();
        e.u64(VERSION).u64(3);
        let mut one = Enc::default();
        encode_envelope(&mut one, &hb);
        e.bytes(&one.0);
        let mut future = Enc::default();
        future.u64(1).u64(2).u64(99).u64(7);
        e.bytes(&future.0);
        e.bytes(&one.0);
        assert_eq!(decode_batch(&e.0).expect("decoded"), vec![hb.clone(), hb]);
    }

    #[test]
    fn garbage_is_rejected_not_panicking() {
        for n in 0..200u8 {
            let junk: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            let _ = decode_batch(&junk);
        }
        let mut b = encode_batch(&[Envelope {
            from: 1,
            to: 2,
            body: Wire::Heartbeat { echo: false },
        }]);
        b.truncate(b.len() - 3);
        assert!(decode_batch(&b).is_err());
    }
}
