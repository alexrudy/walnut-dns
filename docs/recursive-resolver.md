# Recursive resolver: design

Status: implemented, but not yet exercised against the real internet (see
[Implementation order](#implementation-order), step 6). The client-side transport stack ([levels L0–L3](#3-the-wire-stack-four-levels)),
the per-resolution budget, the delegation cache, the recursor loop, the `NsAddr`
knot, coalescing, the answer-cache layer and the server wiring are implemented
and tested; see
[Type sketch](#type-sketch) and [Implementation order](#implementation-order).

## Goals and decisions

| Question | Decision |
|---|---|
| Audience | Both walnut-dns's own server *and* an embeddable library resolver |
| Composition | Tower services and layers wherever the problem is tower-shaped |
| DNSSEC validation | Not required for v1; the design leaves a slot (see [Later](#later)) |
| Cache | SQLite, reusing the existing `DnsCache` backend, plus a delegation cache |
| Root hints | Compiled in; seeded into SQLite on startup (so the delegation cache always has a floor) |

Because it is a library, every tunable (limits, timeouts, hints, cache) is a
constructor argument or a layer, never a global, and every dependency of the
recursor is a trait or `tower::Service` that an embedder can replace. A
consequence which is tested (`net/tests/client_stack_tests.rs`): any layer of
the wire stack can be left out of a hand-built stack, and the rest still works.

## Building blocks

Two service levels exist, and the recursor sits between them:

| Level | Request → Response | Pieces |
|---|---|---|
| Wire | `ExchangeRequest → DnsResponse` (and `DnsRequest → DnsResponse` for a stub, via `FixedServers`) | the [four levels below](#3-the-wire-stack-four-levels), `DnsCacheService`, `SharedService` |
| Semantic | `DnsQuery → QueryLookup` | `Resolver<Catalog>`, `HostsResolver`, `ReservedNamesResolver`, `CNameResolver`, limit layers |

The recursor is a *semantic* service (`DnsQuery → QueryLookup`) whose
implementation talks to a *wire* service.

## Architecture

```
caller
  │  DnsQuery
  ▼
Hosts → Reserved → Coalesce → AnswerCache → CName → Recursor ──┬── DelegationCache (SQLite)
                                  ▲                            ├── NsAddr  ──┐ (re-enters the stack at the top)
                                  └────────────────────────────┼─────────────┘
                                                               └── Exchange stack (wire), per hop:
                                                                   Retry → Case(0x20) → Bailiwick → Validate → Edns
                                                                     → Exchange → Dispatcher → Nameserver → Channel
```

### 1. The `Recursor` is a service; its loop is not a stack of layers

`Recursor: Service<DnsQuery, Response = QueryLookup>`. Inside `call`, an `async`
loop does the iterative resolution:

1. Find the closest enclosing delegation (NS + glue) for the qname in the
   delegation cache, falling back to the root hints.
2. Pick the server addresses (using `NsAddr` for any NS names without glue).
3. Send the query through the exchange stack, as an `ExchangeRequest` naming the
   zone and servers.
4. Classify the response: answer, CNAME, referral (loop with the new zone cut),
   NODATA/NXDOMAIN (negative), or failure (try other servers).

Each hop is *not* a layer. A layer-per-hop design would need depth/count state
that survives tower's clone-per-call model (the old limit layers got this
wrong, see below). The loop is one cohesive algorithm that *awaits services*;
composability comes from what it depends on and what wraps it.

`poll_ready` for the recursor is `Ready(Ok)`: it has no backpressure of its own
(`Resolver::poll_ready` was `todo!()`; fixed). Backpressure, if wanted, is a
`ConcurrencyLimit`/`Buffer` layer in front of it. Sub-queries are issued via
`service.clone().oneshot(...)`, the same pattern `CNameResolver` uses.

The requests the recursor builds for each hop set, in `DnsRequestOptions`:
`recursion_desired = false` (it is the one recursing), `use_edns = true`,
`case_randomization = true`, and `edns_set_dnssec_ok` according to whether
validation is on.

### 2. Per-resolution state lives in the request

Services in the stack are stateless and `Clone`. State that spans one top-level
resolution rides in `DnsQuery::context()` (a `ResolveContext`):

- `depth`: nesting of sub-queries (CNAME targets, NS address lookups);
- a shared, atomic count of upstream queries;
- an optional deadline.

Anything that issues a sub-query must derive it with `DnsQuery::child`, which
deepens the context and *shares* the budget. Limit layers read the context, so
they apply uniformly no matter where in the stack they are placed, and one
instance serves any number of concurrent resolutions.

The wire stack does not see a `ResolveContext` yet: `ExchangeRequest` has no
field for it, so the per-hop `Retry` deadline is its own configured timeout
rather than the remainder of the resolution's deadline. See [Open
questions](#open-questions).

### 3. The wire stack: four levels

Everything below the recursor is a stack of four levels, each with one job. Code
lives in `net/src/client/`.

```
L3  Exchange layers   ExchangeRequest → DnsResponse   query semantics: retry, 0x20, bailiwick, validation, EDNS
L2  Dispatcher        ServerRequest → Message         which servers: order, race, registry of nameservers
L1  Nameserver        NameserverRequest → Message     which transport: policy, fallback, TC→TCP, timeout, health
L0  Channel           Message → Message               bytes on the wire to one endpoint
```

#### L0: `Channel` (`channel.rs`, `endpoint.rs`)

A connection (pool) to exactly one `Endpoint { addr: SocketAddr, transport }`.
`Transport` is `Udp | Tcp | Tls { auth } | Https { auth, path }`, and `TlsAuth` is
`Verify(server_name)` or `Opportunistic` (encrypt without authenticating, RFC 7858
§4.1; the only option for an authoritative server with no known name).
`ChannelManager::connect(&Endpoint)` builds channels cheaply and lazily from
shared `ChannelSettings` (bind addresses per family, base TLS config, connect
and idle timeouts). A channel has no policy: no retries, no fallback, no stats.

Responses are matched to requests by ID and, for UDP, by source address: a
datagram from an address other than the one asked is refused as
`InvalidResponse`. (DoH zeroes the ID on the wire per RFC 8484 and restores the
caller's ID on the response.)

#### L1: `Nameserver` (`nameserver/mod.rs`, `config.rs`, `monitor.rs`)

All of one IP's channels, plus what has been learned about each: a
`MonitoredConnection<Channel>` per transport. A request is tried over the
channels in order until one answers:

- **Order**: failing channels last; then the `TransportPolicy` preference
  (`PlainFirst`, `EncryptedFirst`, `EncryptedOnly`, `StreamOnly`); then measured
  health (connected, then least busy, then fastest). Stats are read as one
  `StatsSnapshot` per channel before sorting, so the order is consistent.
- **Fallback**: on a transport failure (`DnsClientError::is_transport_failure`),
  including a timeout, the next channel is tried.
- **TC → TCP**: a truncated UDP answer is retried over a stream; the truncated
  answer is returned only if no stream can improve on it. This is here, not a
  layer, because it needs the nameserver's transport list.
- **Per-try timeout** (`HealthConfig::request_timeout`): applied around each
  channel attempt, so a timeout is a recorded failure (the channel is demoted
  and its SRTT penalized) and falls through to the next transport. It cannot
  live above the nameserver: cancelling a request records nothing.
- **Health**: each channel keeps a smoothed RTT (blended samples, decaying
  towards "fast" when idle, penalized to the maximum on failure) and a priority
  tier. A failure demotes the channel for `HealthConfig::failure_backoff`, then
  it is given another chance.
- **Per-request restriction**: a `TransportFilter` (`Any` or `StreamOnly`) rides
  on the request, on top of the policy. The 0x20 layer uses it to retry over a
  stream.

#### L2: `Dispatcher` and `NameserverRegistry` (`nameserver/dispatch.rs`, `registry.rs`)

`Dispatcher: Service<ServerRequest { message, servers, transports }>`. It looks
each address up in a `NameserverRegistry`, orders the nameservers by its
`DispatchStrategy` (connection stats, round robin, or the given order), and
races them with happy eyeballs (`num_concurrent_requests`, `attempt_delay`).

The registry maps `IpAddr → Nameserver`. A nameserver is shared between all
callers, so its health history accumulates across requests and zones. Addresses
not configured individually are built on first use from a `NameserverProfile`
(transports, policy, health): `NameserverProfile::plain()` (UDP then TCP) is
what a recursor uses for authoritative servers. A stub is a registry holding its
configured nameservers, with a constant server list supplied by `FixedServers`.
Stub and recursor are the same code path.

#### L3: exchange layers (`exchange.rs`, `retry.rs`, `case.rs`, `validate.rs`, `bailiwick.rs`, `edns.rs`)

```rust
pub struct ExchangeRequest {
    pub request: DnsRequest,        // message, options
    /// Zone the servers are authoritative for. `None` for a stub/forwarder.
    pub zone: Option<Name>,
    pub servers: Vec<IpAddr>,
    pub transports: TransportFilter,
}
```

Every layer is a `Service<ExchangeRequest, Response = DnsResponse>` wrapping
another, independently testable and optional. In the order a request meets them:

| Layer | Does | Needs |
|---|---|---|
| `Retry` | Tries the exchange again after a transport failure or timeout, up to `attempts` tries inside an overall `timeout`. Never retries an answer, even an error response. No delay between attempts: the failed server has been demoted, so the next attempt goes elsewhere. | |
| `CaseRandomization` | For requests with `case_randomization`, randomizes the query name and checks the response echoes it exactly. On a mismatch: `retry_tcp` (default) re-sends restricted to streams and accepts that answer whatever its case, or `fail`. Restores the caller's case in the response. | |
| `Bailiwick` | Drops records a server has no business saying (below). | `zone` set |
| `ResponseValidation` | Requires a response to be a response, with the request's ID and opcode, echoing its question. An invalid response is `InvalidResponse`, which counts as a transport failure, so it is retried. | |
| `EdnsRequest` | Adds an OPT when `use_edns`: payload size (512 up to the codec's receive limit), DO bit from the options. The client-side counterpart of the server's `services::edns`. | |
| `Exchange` | Hands the message and servers to the `Dispatcher` and parses the reply. | |

`Bailiwick` sits above `ResponseValidation`, so a response is validated before
it is filtered. For a server for zone `Z` asked about `q`, it keeps:

- **Answer**: records at `q` or at names a CNAME chain from `q` leads to, at or
  below `Z`. A CNAME may leave the zone; nothing about its target is believed,
  because the recursor looks that up itself.
- **Authority**: records at or below `Z`; NS, SOA and DS must also be at an
  ancestor of the name asked about, so a server for `com` cannot hand over a
  delegation for an unrelated `evil.com`.
- **Additional**: records at or below `Z` which a kept record points at (NS, MX,
  SRV or CNAME target): glue. Glue for a nameserver outside `Z` is dropped, so it
  gets resolved properly.

`FixedServers` turns a `DnsRequest` into an `ExchangeRequest` with a constant
server list and no zone. `Client::new` assembles:

```
FixedServers → Retry → Case → Validate → Edns → Exchange → Dispatcher
```

with no `Bailiwick`, which does nothing without a zone. The recursor assembles
the same pieces with `Bailiwick` added.

#### Configuration and defaults

All durations are human-readable in TOML (`"2s"`, `"150ms"`).

| Setting | Where | Default |
|---|---|---|
| Per-try timeout | `HealthConfig::request_timeout` | 2s |
| Failure backoff | `HealthConfig::failure_backoff` | 30s |
| Connect timeout | `ChannelSettings` | 2s |
| Idle timeout | `ChannelSettings` | 60s |
| Transport policy | `NameserverConfig::policy` | `EncryptedFirst` |
| Concurrent servers / hedge delay | `DispatchConfig` | 2 / 150ms |
| Attempts / overall timeout | `RetryConfig` | 2 / 5s |
| 0x20 mismatch | `CaseConfig::on_mismatch` | `retry_tcp` |
| Advertised UDP payload | `ClientConfiguration::max_payload_len` | 2048 |

A recursor is expected to tighten the timeouts (authoritative servers are often
dead), for example a 1s per-try timeout with 3 attempts. That is configuration,
not code.

### 4. `NsAddr`: nameservers without glue re-enter the whole resolver

When a delegation has NS names but no glue, the address lookups go through
`NsAddr: Service<Name, Response = Vec<IpAddr>>`, which calls the *top* of the
stack, so the cache, coalescing and limits apply, and the sub-query is built with
`DnsQuery::child` so it shares the parent's budget and depth. `RecursionLimit`
therefore also bounds the NS-lookup chains that cause resolver loops.

The stack has to reference itself. Tie the knot with a handle that is filled in
after construction:

```rust
pub struct StackHandle(Arc<OnceLock<SharedService<DnsQuery, QueryLookup, LookupError>>>);
```

`SharedService` already gives the type erasure. If the stack must be droppable,
store a `Weak` in the recursor so the cycle doesn't leak. Referral hops do *not*
go through this handle, only glue lookups.

### 5. Caching: answers and delegations

- **Answer cache**: the existing `DnsCache` (keyed by `Query`, SQLite-backed),
  positive and negative entries. It is a layer at the semantic level
  (`QueryLookup`); the wire-level `DnsCacheService` remains for stub clients.
- **Delegation cache** (new): maps a zone name to its NS RRset and glue.

  ```rust
  #[async_trait]
  pub trait DelegationCache {
      /// Closest enclosing delegation for `name` (walks labels upward).
      async fn closest(&self, name: &Name, now: Timestamp)
          -> Result<Option<Delegation>, BoxError>;
      async fn insert(&self, delegation: &Delegation, now: Timestamp)
          -> Result<(), BoxError>;
  }
  ```

  SQLite table keyed by zone name, with per-server addresses and expiry (NS TTL
  bounds the entry; glue addresses are stored with their own TTLs and may expire
  earlier, in which case the NS name is re-resolved via `NsAddr`). Only records
  which survived `Bailiwick` are ever inserted.

  As built: `closest` skips expired entries so the search falls through to a
  shallower ancestor, and drops expired glue while keeping the NS name (which
  then reports as `unresolved`). `insert` replaces the zone's entry and clamps
  expiries to `DelegationConfig { min_ttl: 60s, max_ttl: 2d, root_ttl: 7d }`
  (the root may live up to `root_ttl`). Names are stored lowercased; only class
  IN is stored. `SQLiteDelegationCache::seed_roots` is called at startup.
- **Root hints**: compiled in as a constant `Delegation` for `.`. On startup they
  are upserted into the delegation table with a floor TTL, so `closest()` always
  terminates at the root. An embedder may pass a different set (private roots,
  tests).
- **Coalescing**: a `Coalesce` layer keyed on `Query` joins identical in-flight
  resolutions into one. It matters far more for a recursor than for a stub and is
  a plain tower layer.

### 6. Server integration

`Catalog` stays authoritative; recursion is an add-on for permitted clients
(`server/recursion.rs`). Three pieces:

- **`RecursionConfig`**: the networks allowed to recurse (default: loopback
  only, since an open resolver is an amplification and cache-probing tool),
  whether a client with no known address is allowed (default: no), and the
  per-resolution timeout (default 10s).
- **`RecursionGate`** at the *front*, taking `Decoded<Message>` because that is
  where the client's address is. `Decoded` now carries `peer()`, set by the
  codec's `with_address` (UDP, TCP and DoH all go through it). For a denied
  client the gate clears RD on the request it passes inward, and always sets RA
  on the response to whether recursion was available *to that client*, and
  restores RD to what the client sent.
- **`RecursiveFallback`** at the *bottom*, around the catalog. When the catalog
  answers a REFUSED with nothing in it (its signal for "not my zone") and RD
  survived the gate, the query goes to the recursor with a
  `ResolveContext::with_deadline`, which is where a resolution's deadline
  comes from. The result is marked non-authoritative and not authenticated.
  `DnsQuery` carries `recursion_desired()` for this.

```
Decoded<Message> ─ RecursionGate ─ MessageMetadata ─ Edns ─ ValidateRequest ─ ValidateLookup
                                                                   ─ RecursiveFallback ┬─ CatalogService
                                                                                       └─ resolver stack
```

A denied client is treated as if it had not asked: authoritative data is
served, everything else is REFUSED, exactly as a server without a recursor.

`RecursiveResolverConfiguration::build` (`recursor/stack.rs`) assembles the
resolver stack (coalesce, answer cache, depth limit, CNAME, recursor, and the
wire stack under it) and returns a `StackHandle`. `walnut-server` uses it when
its configuration file has a `[recursion]` table.

On the wire the server and the recursor negotiate EDNS independently:
`services::edns` answers the client with the server's own limits, and the
recursor's `EdnsRequest` sets its own advertisement on upstream queries. Nothing
from the client's OPT passes through.

## Already landed

These are in the tree and tested:

- **`ResolveContext`** (`messages/resolver.rs`): per-resolution depth, shared
  query counter, optional deadline. `DnsQuery::child` derives sub-queries.
  `DnsQuery::new`/`From<Query>`/`TryFrom<Message>` create a fresh context, so
  existing call sites are unchanged.
- **Limit layers rewritten** (`recursor/limit.rs`). Before, `RecursionLimit`
  held `depth` in the service struct (per-instance and never decremented, so it
  became a lifetime cap) and `QueryCountLimit` shared one `Arc` counter across
  every clone and request (a lifetime cap on the whole service, never reset).
  Now both are stateless and read the request's context. They are generic over
  a small `HasContext` trait, and `RecursionLimitLayer` /
  `QueryCountLimitLayer` are provided. Tests cover isolation between
  resolutions and sharing between clones and children.
- **`CNameResolver`** keeps its own local CNAME counter (its limit is *per
  response*, not per resolution) and issues sub-queries with `child()`, so outer
  limits apply to CNAME chains too.
- **`Resolver::poll_ready`** no longer `todo!()`s.
- **The wire stack, L0–L3** (above): `Channel`/`ChannelManager`, `Nameserver`
  with `TransportPolicy`, fallback, TC→TCP, per-try timeouts and SRTT health,
  `Dispatcher` and `NameserverRegistry`, and the `Retry`, `CaseRandomization`,
  `Bailiwick`, `ResponseValidation` and `EdnsRequest` layers, with `Client`
  built on them. This replaced the old `Pool` and `NameServerConnection`.

## Type sketch

Signatures only for what is not built; names are not final.

```rust
/// recursor/mod.rs
pub struct Recursor<X, N, D> {
    exchange: X,          // Service<ExchangeRequest, Response = DnsResponse, Error = DnsClientError>
    ns_addr: N,           // Service<(Name, ResolveContext), Response = Vec<IpAddr>>
    delegations: D,       // DelegationCache
    roots: Arc<Delegation>,
    config: RecursorConfig,
}

impl<X, N, D> Service<DnsQuery> for Recursor<X, N, D> { /* Response = QueryLookup, Error = LookupError */ }

pub struct RecursorConfig {
    pub max_referrals: usize,        // per resolution, in addition to RecursionLimit
    pub servers_per_zone: usize,     // how many of a zone's servers go in one ExchangeRequest
    pub qname_minimisation: bool,    // RFC 9156, on by default
    pub max_minimised: usize,        // shortened queries before sending the rest at once
}

/// A zone cut: who to ask about names beneath `zone`.
pub struct Delegation {
    pub zone: Name,
    pub servers: Vec<NsEntry>,
    pub expires: CacheTimestamp,
}

pub struct NsEntry {
    pub name: Name,
    pub addrs: Vec<(IpAddr, CacheTimestamp)>,  // empty => needs NsAddr
}
```

Assembly (embedder-facing). The exchange stack, built from the pieces above:

```rust
let registry = NameserverRegistry::with_profile(channels, NameserverProfile::plain());
let exchange = ServiceBuilder::new()
    .layer(RetryLayer::new(RetryConfig::new(3, Duration::from_secs(5))))
    .layer(CaseRandomizationLayer::new(CaseConfig::default()))
    .layer(BailiwickLayer::new())
    .layer(ResponseValidationLayer::new())
    .layer(EdnsRequestLayer::new())
    .service(Exchange::new(Dispatcher::new(registry, DispatchConfig::default())));
```

and the semantic stack on top of it:

```rust
let stack = ServiceBuilder::new()
    .layer(HostsLayer::new(hosts))
    .layer(ReservedNamesLayer::new(..))
    .layer(CoalesceLayer::new())
    .layer(AnswerCacheLayer::new(cache.clone()))
    .layer(QueryCountLimitLayer::new(32))
    .layer(RecursionLimitLayer::new(8))
    .layer(CNameResolverLayer::new(8))
    .service(Recursor::new(exchange, ns_addr, cache.clone(), RootHints::compiled_in()));
handle.set(SharedService::new(stack.clone()));   // tie the NsAddr knot
```

## Not tower-shaped (and that is fine)

The delegation walk, server selection and referral/answer classification are one
algorithm. Forcing them into layers would hide the state machine. The boundary
is: algorithm inside `Recursor`; everything it *calls* and everything that
*wraps* it is a service or layer.

## Implementation order

1. ~~Budget in the request; fix limit layers.~~ (done)
2. ~~The wire stack: `Channel`, `Nameserver`, `Dispatcher` + registry, and the
   exchange layers (retry, 0x20, validation, EDNS, bailiwick), with `Client`
   rebuilt on them.~~ (done)
3. ~~`Delegation` + `DelegationCache` (SQLite table, migration), root hints seed.~~
   (done: `recursor/delegation.rs` has the types, `MemoryDelegationCache` and
   `RootHints`; `database/delegation.rs` has `SQLiteDelegationCache`;
   migration `02.delegation.sql`.)
4. ~~`Recursor` loop with an in-memory `Exchange` fake for tests.~~ (done:
   `recursor/iterate.rs`. `Recursor<X, N, D>` takes the exchange stack, an
   `NsLookup` service for glue-less nameservers, and a `DelegationCache`.
   Tests cover referral chains, glue-less delegations, in-zone nameservers
   without glue, referral loops, sideways referrals, lame servers, NXDOMAIN,
   CNAME answers, and the query, referral and deadline limits.)
   `NsLookup` got its real implementation in step 5.
5. ~~`NsAddr` knot, `Coalesce`, semantic-level answer-cache layer, and the
   `ResolveContext` deadline in the exchange stack.~~ (done:
   `recursor/nsaddr.rs` has `StackHandle` and `NsAddr`; `recursor/coalesce.rs`
   has `Coalesce`; `cache/answer.rs` has `AnswerCache`; `ExchangeRequest` has a
   `deadline` which `Retry` honours. An end-to-end test builds the full stack
   and resolves a glue-less delegation and a CNAME through it.)
   - `StackHandle` *owns* the stack and `NsAddr` holds a `Weak`, so there is no
     cycle and dropping the handle drops the stack.
   - `Coalesce` only joins depth-0 queries. A sub-query may ask for something in
     flight further up its own chain (a.com's server is named under b.com and
     vice versa); joining it would deadlock the resolution on itself.
   - Limit layers fail with `LimitError`/`RecursionError`; place
     `.map_err(LookupError::from)` above each so the stack's error stays
     `LookupError` (exceeding a limit is SERVFAIL).
   - `QueryLookup::ttl` no longer panics on an already-expired lookup (an empty
     NODATA with no SOA has a zero TTL and arrives "expired").
6. ~~Server wiring (RD/RA, ACL).~~ (done: `server/recursion.rs`,
   `recursor/stack.rs`, and `walnut-server` with `[recursion]`.)
   - The recursor charges the shared query budget for each upstream query
     itself, so the assembled stack has no `QueryCountLimit` layer. The
     layers remain available for hand-built stacks.
   - Not verified against the real internet: development ran without outbound
     DNS. The server was run end to end (RD/RA set, SERVFAIL when the roots are
     unreachable), and everything else is tested against fakes.

## Housekeeping and limits

- **Registry eviction.** `NameserverRegistry` keeps at most
  `registry_capacity` (default 4096) nameservers built from the profile,
  dropping the least recently used. Eviction forgets that server's SRTT and
  failure history and closes its idle connections; requests in flight keep
  theirs. Nameservers inserted explicitly are pinned and never evicted.
- **Cache cleanup.** Caches skip expired entries on read but never delete them.
  `recursor::maintenance::spawn_cleanup(interval, answers, delegations)` does
  it on a timer and stops when its guard is dropped; `walnut-server` runs it
  every five minutes.
- **QNAME minimisation (RFC 9156, relaxed mode).** At each zone cut the
  recursor asks for `NS` of the name truncated to one label below the zone,
  instead of the full question, so a server only learns the part of the name
  it is responsible for. A referral descends as usual. An authoritative
  NODATA, or NS records from the server we asked (a co-hosted child zone), mean
  "not a cut": ask about the next label from the same servers. Anything
  untrustworthy (NXDOMAIN for an empty non-terminal, an odd answer, or every
  server failing the short query) switches minimisation off for the rest of
  that resolution and sends the full name. After `max_minimised` short
  queries the rest of the name goes at once. Its cost is extra upstream
  queries on cold caches; the cached delegations make later lookups cheap.

## Later

- **DNSSEC validation**: a `Validate` layer between `CName` and `Recursor`,
  using the `proof.rs` types and re-entering via the stack handle for DS/DNSKEY
  fetches. `ResolveContext` is where a DO/validation-mode flag would live. Once
  validation exists, `Bailiwick` should also hold RRSIG and NSEC to stricter
  rules; today authority records other than NS, SOA and DS need only be in the
  zone. Companion track: [dnssec-plan.md](dnssec-plan.md) (authoritative
  signing).
- Deadline enforcement as a layer reading `ResolveContext::expired`.
- Aggressive NSEC caching, serve-stale, prefetch.
- Wire stack refinements: a retry timeout derived from a server's SRTT rather
  than a fixed one; DNAME handling in `Bailiwick` (the proto has no `DNAME` type
  yet).

## Open questions

- Should `ResolveContext` (and `DnsQuery::child`) be considered public, stable
  API for embedders writing their own layers? Currently yes; `HasContext` lets
  them use their own request types. (The deadline now reaches the wire stack as
  a field on `ExchangeRequest`; the query budget does not.)
- Opportunistic DoT to authoritative servers: should `NameserverProfile` for a
  recursor try it (it costs a failed connect to the many servers which do not
  offer it), or stay plain?
- A response with `Bailiwick` violations says something about the server. Should
  the recursor lower its trust, or try another server, rather than only using the
  filtered response?
- Source-address checking is strict (as BIND and Unbound are); a multi-homed
  server replying from a different address fails as `InvalidResponse`. Is a
  tolerance switch wanted?
- Whether the delegation cache and answer cache share one SQLite connection pool
  or live in separate files.
