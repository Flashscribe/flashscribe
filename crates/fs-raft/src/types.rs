//! Raft's data types: entries, messages, membership, snapshots.

use std::collections::BTreeSet;

/// A node id. `0` is never a valid id.
pub type NodeId = u64;

/// Who takes part in a group.
///
/// Voters elect leaders and form quorums; learners only receive the log
/// (a new node catches up as a learner before it is promoted).
///
/// During a change of more than one voter the group is in a **joint**
/// configuration (Raft dissertation, section 4.3): `outgoing` holds the old
/// voters, and every decision (election, commit, read) needs a majority of
/// `voters` *and* of `outgoing`. Swapping voters atomically this way never
/// passes through an intermediate set that a single rack failure could
/// take below quorum.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Membership {
    /// Voting members (the incoming set, when joint).
    pub voters: BTreeSet<NodeId>,
    /// Non-voting members.
    pub learners: BTreeSet<NodeId>,
    /// The old voters while joint; empty otherwise.
    pub outgoing: BTreeSet<NodeId>,
}

impl Membership {
    /// A membership of these voters and no learners.
    pub fn voters(ids: impl IntoIterator<Item = NodeId>) -> Self {
        Self {
            voters: ids.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Votes needed for a majority of `voters`.
    pub fn quorum(&self) -> usize {
        self.voters.len() / 2 + 1
    }

    /// Whether this is a joint configuration.
    pub fn is_joint(&self) -> bool {
        !self.outgoing.is_empty()
    }

    fn sets(&self) -> impl Iterator<Item = &BTreeSet<NodeId>> {
        std::iter::once(&self.voters).chain((!self.outgoing.is_empty()).then_some(&self.outgoing))
    }

    /// Whether the nodes for which `yes` holds form a quorum (a majority
    /// of each voter set).
    pub fn has_quorum(&self, yes: impl Fn(NodeId) -> bool) -> bool {
        self.sets()
            .all(|s| s.iter().filter(|v| yes(**v)).count() > s.len() / 2)
    }

    /// Whether the nodes for which `no` holds make a quorum impossible.
    pub fn quorum_impossible(&self, no: impl Fn(NodeId) -> bool) -> bool {
        self.sets().any(|s| {
            let against = s.iter().filter(|v| no(**v)).count();
            s.len() - against <= s.len() / 2
        })
    }

    /// The highest index a quorum has, given each voter's matched index.
    pub fn quorum_index(&self, matched: impl Fn(NodeId) -> u64) -> u64 {
        self.sets()
            .map(|s| {
                let mut m: Vec<u64> = s.iter().map(|v| matched(*v)).collect();
                m.sort_unstable_by(|a, b| b.cmp(a));
                m.get(s.len() / 2).copied().unwrap_or(0)
            })
            .min()
            .unwrap_or(0)
    }

    /// Every voter, incoming or outgoing.
    pub fn all_voters(&self) -> BTreeSet<NodeId> {
        self.voters.union(&self.outgoing).copied().collect()
    }

    /// Whether `id` votes (in either set).
    pub fn is_voter(&self, id: NodeId) -> bool {
        self.voters.contains(&id) || self.outgoing.contains(&id)
    }

    /// Every member: voters (both sets) and learners.
    pub fn members(&self) -> impl Iterator<Item = NodeId> + '_ {
        self.all_voters()
            .into_iter()
            .chain(self.learners.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    /// Whether `id` is a member.
    pub fn contains(&self, id: NodeId) -> bool {
        self.is_voter(id) || self.learners.contains(&id)
    }
}

/// What a log entry carries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Payload {
    /// Appended by every new leader, so it can commit entries of its term.
    Noop,
    /// An application command, opaque to Raft.
    Command(Vec<u8>),
    /// A new membership. It takes effect as soon as it is in a node's log
    /// (not when committed), as in the Raft dissertation's single-server
    /// changes.
    Membership(Membership),
}

/// A log entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Entry {
    /// Position in the log, from 1.
    pub index: u64,
    /// The term of the leader that created it.
    pub term: u64,
    /// Contents.
    pub payload: Payload,
}

/// What must survive a crash besides the log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HardState {
    /// The latest term this node has seen.
    pub term: u64,
    /// Whom it voted for in `term`.
    pub vote: Option<NodeId>,
}

/// Describes a snapshot: the state after applying entries up to `index`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotMeta {
    /// Last entry included.
    pub index: u64,
    /// Its term.
    pub term: u64,
    /// The membership as of `index`.
    pub membership: Membership,
}

/// A state-machine snapshot. The data is opaque to Raft.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Position and membership.
    pub meta: SnapshotMeta,
    /// The application's serialized state.
    pub data: Vec<u8>,
}

/// A message between nodes of one group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Sender.
    pub from: NodeId,
    /// Recipient.
    pub to: NodeId,
    /// The sender's term (for pre-votes: the term it would campaign in).
    pub term: u64,
    /// Contents.
    pub body: Body,
}

impl Body {
    /// The message kind, for logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::PreVote { .. } => "PreVote",
            Self::PreVoteResp { .. } => "PreVoteResp",
            Self::Vote { .. } => "Vote",
            Self::VoteResp { .. } => "VoteResp",
            Self::Append { .. } => "Append",
            Self::AppendResp { .. } => "AppendResp",
            Self::Heartbeat { .. } => "Heartbeat",
            Self::HeartbeatResp { .. } => "HeartbeatResp",
            Self::Snapshot(_) => "Snapshot",
        }
    }
}

/// Message contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Would you vote for me? Changes no state on either side.
    PreVote {
        /// Candidate's last log index.
        last_index: u64,
        /// Candidate's last log term.
        last_term: u64,
    },
    /// Answer to a pre-vote.
    PreVoteResp {
        /// Whether it would.
        granted: bool,
    },
    /// Vote for me.
    Vote {
        /// Candidate's last log index.
        last_index: u64,
        /// Candidate's last log term.
        last_term: u64,
    },
    /// Answer to a vote request.
    VoteResp {
        /// Whether it did.
        granted: bool,
    },
    /// Log entries (possibly none) following `prev_index`.
    Append {
        /// Index of the entry before `entries`.
        prev_index: u64,
        /// Its term, which the follower must have at `prev_index`.
        prev_term: u64,
        /// New entries.
        entries: Vec<Entry>,
        /// Leader's commit index.
        commit: u64,
    },
    /// Answer to `Append` or `Snapshot`.
    AppendResp {
        /// The follower's log did not match at the given `prev_index`.
        reject: bool,
        /// On success: the follower's log matches the leader's up to here.
        /// On rejection: the `prev_index` that did not match.
        index: u64,
        /// On rejection: the highest index that may match (a hint for the
        /// leader's next attempt).
        hint: u64,
    },
    /// Keeps followers from campaigning; also confirms leadership for reads.
    Heartbeat {
        /// The commit index, capped at what this follower is known to have.
        commit: u64,
        /// The leader's latest read sequence number.
        read_seq: u64,
    },
    /// Answer to a heartbeat.
    HeartbeatResp {
        /// The read sequence number it carried.
        read_seq: u64,
    },
    /// The leader's snapshot, for a follower behind its compacted log.
    Snapshot(Snapshot),
}

/// A linearizable read that may now be served once the state machine has
/// applied `index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadState {
    /// The caller's context from [`crate::Raft::read_index`].
    pub ctx: u64,
    /// Serve the read after applying at least this index.
    pub index: u64,
}

/// Everything the caller must act on after driving the node.
///
/// Persistence already happened inside the calls that produced this (the
/// storage is written synchronously), so messages may be sent right away.
#[derive(Debug, Default)]
pub struct Ready {
    /// Restore the state machine from this first, if set.
    pub snapshot: Option<Snapshot>,
    /// Then apply these, in order.
    pub committed: Vec<Entry>,
    /// Send these.
    pub messages: Vec<Message>,
    /// Reads that may be served once their index is applied.
    pub reads: Vec<ReadState>,
    /// Contexts of reads abandoned because this node stopped leading:
    /// answer them "not the leader" (they were never confirmed).
    pub dropped_reads: Vec<u64>,
}

/// Errors from driving a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftError {
    /// Only the leader accepts this; here is the leader, if known.
    NotLeader(Option<NodeId>),
    /// The leader has not yet committed an entry of its term; retry soon.
    NotReady,
    /// A membership change is still in progress.
    ChangeInProgress,
    /// The membership change is not allowed (more than one voter changed,
    /// or no voters left).
    InvalidChange(String),
    /// Storage failed; the node must stop (fail-stop) and be restarted
    /// from what storage holds.
    Storage(String),
    /// A protocol invariant was violated (a leader tried to overwrite a
    /// committed entry). Never expected; the node must stop.
    Safety(String),
}

impl std::fmt::Display for RaftError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotLeader(Some(l)) => write!(f, "not the leader (leader is {l})"),
            Self::NotLeader(None) => write!(f, "not the leader (none known)"),
            Self::NotReady => write!(f, "leader not ready yet"),
            Self::ChangeInProgress => write!(f, "a membership change is in progress"),
            Self::InvalidChange(m) => write!(f, "invalid membership change: {m}"),
            Self::Storage(m) => write!(f, "storage: {m}"),
            Self::Safety(m) => write!(f, "safety violation: {m}"),
        }
    }
}

impl std::error::Error for RaftError {}
