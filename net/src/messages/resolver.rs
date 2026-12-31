use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use walnut_proto::{
    op::{Edns, Message, Query},
    serialize::binary::DecodeError,
};

/// Per-resolution state, carried with the request.
///
/// Services in a resolver stack are stateless and `Clone`, so anything that
/// must be tracked across the sub-queries of one top-level resolution (depth,
/// upstream query budget, deadline) lives here instead. Cloning is cheap, and
/// clones share the same query counter. Use [`ResolveContext::descend`] to get
/// a context for a sub-query one level deeper.
#[derive(Debug, Clone, Default)]
pub struct ResolveContext {
    shared: Arc<SharedBudget>,
    depth: usize,
}

#[derive(Debug, Default)]
struct SharedBudget {
    queries: AtomicUsize,
    deadline: Option<Instant>,
}

impl ResolveContext {
    /// A new, unbounded context.
    pub fn new() -> Self {
        Self::default()
    }

    /// A new context which expires at `deadline`.
    pub fn with_deadline(deadline: Instant) -> Self {
        Self {
            shared: Arc::new(SharedBudget {
                queries: AtomicUsize::new(0),
                deadline: Some(deadline),
            }),
            depth: 0,
        }
    }

    /// Nesting depth of this query within its resolution (0 for the top level).
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Number of queries charged so far across the whole resolution.
    pub fn queries(&self) -> usize {
        self.shared.queries.load(Ordering::Relaxed)
    }

    /// The instant at which this resolution gives up, if it has a deadline.
    pub fn deadline(&self) -> Option<Instant> {
        self.shared.deadline
    }

    /// Has the resolution deadline passed?
    pub fn expired(&self) -> bool {
        self.shared.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// A context for a sub-query: one level deeper, sharing the budget.
    pub fn descend(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            depth: self.depth + 1,
        }
    }

    /// Charge one query against the shared budget, returning the count
    /// *before* this charge.
    pub fn charge(&self) -> usize {
        self.shared.queries.fetch_add(1, Ordering::Relaxed)
    }
}

/// The request object for a single DNS query.
#[derive(Debug, Clone)]
pub struct DnsQuery {
    query: Query,
    edns: Option<Edns>,
    context: ResolveContext,
    recursion_desired: bool,
}

impl DnsQuery {
    pub fn new(query: Query, edns: Option<Edns>) -> Self {
        Self {
            query,
            edns,
            context: ResolveContext::new(),
            recursion_desired: true,
        }
    }

    /// Whether the client asked for recursion (the RD bit). A server decides,
    /// from this and its own policy, whether to resolve names it is not
    /// authoritative for. Queries made directly of a resolver want recursion,
    /// so this is true unless set otherwise.
    pub fn recursion_desired(&self) -> bool {
        self.recursion_desired
    }

    /// Set whether the client asked for recursion.
    pub fn with_recursion_desired(mut self, recursion_desired: bool) -> Self {
        self.recursion_desired = recursion_desired;
        self
    }

    /// Replace the resolution context.
    pub fn with_context(mut self, context: ResolveContext) -> Self {
        self.context = context;
        self
    }

    /// The per-resolution context.
    pub fn context(&self) -> &ResolveContext {
        &self.context
    }

    /// A new query for a sub-lookup (e.g. a CNAME target or nameserver
    /// address) which inherits this query's EDNS options and shares its
    /// resolution budget, one level deeper.
    pub fn child(&self, query: Query) -> Self {
        Self {
            query,
            edns: self.edns.clone(),
            context: self.context.descend(),
            recursion_desired: self.recursion_desired,
        }
    }

    pub fn extensions(&self) -> Option<&Edns> {
        self.edns.as_ref()
    }

    pub fn query(&self) -> &Query {
        &self.query
    }

    pub fn into_query(self) -> Query {
        self.query
    }
}

impl From<Query> for DnsQuery {
    fn from(query: Query) -> Self {
        Self::new(query, None)
    }
}

impl TryFrom<Message> for DnsQuery {
    type Error = DecodeError;

    fn try_from(message: Message) -> Result<Self, Self::Error> {
        if message.queries.len() != 1 {
            return Err(DecodeError::BadQueryCount(message.queries.len()));
        }

        let query = message
            .queries
            .into_iter()
            .next()
            .ok_or(DecodeError::BadQueryCount(0))?;
        let edns = message.edns;
        let recursion_desired = message.metadata.recursion_desired;
        Ok(DnsQuery::new(query, edns).with_recursion_desired(recursion_desired))
    }
}

impl Deref for DnsQuery {
    type Target = Query;

    fn deref(&self) -> &Self::Target {
        &self.query
    }
}
