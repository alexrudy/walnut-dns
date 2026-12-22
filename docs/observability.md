# Observability: logs, traces and metrics

walnut-dns reports in three ways, for three audiences:

| | For | Cost when unused |
|---|---|---|
| **Metrics** (`metrics` facade) | "How often? How slow?" Operators and the open design questions | A no-op without a recorder |
| **Logs** (`tracing` events) | "Why did *this* query behave that way?" | Filtered by level |
| **Spans** | Following one request through the layers | Created only at `debug` and below |

Metrics are the primary tool. They are cheap, and they are what answers the open
questions in [recursive-resolver.md](recursive-resolver.md). Logs explain single
cases; they are not for counting.

## Running it

```toml
# walnut-server.toml
database = "zones.db"
metrics_address = "127.0.0.1:9153"

[recursion]
```

```
walnut-server --cfg walnut-server.toml
curl -s http://127.0.0.1:9153/metrics
```

`metrics_address` is off by default. Bind it to a private address: it exposes
traffic volumes. Embedders install any `metrics` recorder themselves and call
`walnut_dns::telemetry::describe()` once to register help text.

With `RUST_LOG` unset the server logs `info` for itself and `warn` for
everything else. `RUST_LOG=walnut_dns=debug` shows every lame server, fallback
and dropped record.

## Logging policy

**Levels**

| Level | Use | Examples |
|---|---|---|
| `error` | A bug or lost data; someone should look | A request handler panicked |
| `warn` | The operator's environment is broken, and it will recur | The cache database fails; cleanup fails; no usable nameserver in a *configured* list |
| `info` | Lifecycle, once per run | Listening; recursion enabled with its policy; metrics address |
| `debug` | Per-request decisions which explain an outcome | A resolution finished (result, queries, referrals, time); a server was lame; minimisation fell back; a record was dropped for bailiwick; recursion denied to a client |
| `trace` | Wire-level and per-message detail | Referrals followed; cache hits; codec reads |

**The rule behind it:** anything *a remote party can cause* is at most `debug`,
and is counted by a metric instead. The internet is full of dead, slow and
lying servers, and clients can send junk; a `warn` per event is both noise and a
way to flood a log. The things `warn` is kept for are failures of *this
deployment*.

**Fields.** Events use structured fields rather than interpolated text, with
consistent names:

| Field | Meaning |
|---|---|
| `dns.label`, `dns.type` | The question (on the `resolve` span) |
| `dns.zone` | The zone whose servers are being asked |
| `dns.address`, `dns.protocol` | One nameserver and transport |
| `dns.servers` | The set of addresses in one exchange |
| `dns.ns` | A nameserver *name* |
| `error` | An error value, as `%error` |

**What is deliberately not logged:** client addresses, except at `debug` when
recursion is denied (an operator asks "why was my client refused?"); response
contents; anything at `info` per request.

## Metrics

Names start `walnut_`; counters end `_total`; durations are seconds. **Labels
come from small fixed sets. No label ever holds a name or an address**; per-server
detail is for logs. (Query names and server addresses are unbounded, and would
exhaust a recorder.)

### Resolution (`recursor/iterate.rs`)

| Metric | Labels | Meaning |
|---|---|---|
| `walnut_resolutions_total` | `result` = `answer` `nodata` `nxdomain` `servfail` | Finished resolutions |
| `walnut_resolution_failures_total` | `reason` = `deadline` `budget` `referrals` `no_servers` `unreachable` | Why a resolution gave up |
| `walnut_resolution_seconds` | | Wall time |
| `walnut_resolution_upstream_queries` | | Queries sent per resolution |
| `walnut_resolution_referrals` | | Referrals followed per resolution |
| `walnut_resolution_start_total` | `from` = `cache` `roots` | Where it began |
| `walnut_upstream_replies_total` | `outcome` = `answer` `negative` `referral` `continue` `fallback` `lame_rcode` `lame_unhelpful` `lame_malformed` `transport_error` | What each upstream reply meant |
| `walnut_ns_addr_total` | `result` = `found` `empty` `error` `skipped_in_zone` | Glue-less nameserver lookups |
| `walnut_qname_minimisation_total` | `event` = `shortened` `continue` `fallback_nxdomain` `fallback_unexpected` `fallback_failed` `cutoff` | QNAME minimisation |
| `walnut_coalesce_total` | `role` = `leader` `joined` `bypassed` | Coalescing |

### Wire (`client/`)

| Metric | Labels | Meaning |
|---|---|---|
| `walnut_nameserver_attempts_total` | `transport`, `outcome` = `ok` `truncated` `timeout` `error` | Each try at a server |
| `walnut_nameserver_attempt_seconds` | same | Time of each try |
| `walnut_exchanges_total` | `outcome` = `ok` `timeout` `error` | An exchange, retries included |
| `walnut_exchange_seconds` | | Its time |
| `walnut_exchange_tries` | | Tries it used |
| `walnut_responses_invalid_total` | `reason` = `wrong_source` `not_response` `id_mismatch` `opcode_mismatch` `no_question` `question_mismatch` | Replies discarded |
| `walnut_case_mismatch_total` | `action` = `retry_tcp` `fail` | 0x20 case not preserved |
| `walnut_bailiwick_violations_total` | | Replies with out-of-bailiwick records |
| `walnut_bailiwick_removed_records_total` | `section` = `answer` `authority` `additional` | Records removed |
| `walnut_registry_nameservers` | | Servers remembered (gauge) |
| `walnut_registry_evictions_total` | | Servers dropped for capacity |

### Caches (`cache/`, `database/`, `recursor/maintenance.rs`)

| Metric | Labels | Meaning |
|---|---|---|
| `walnut_cache_lookups_total` | `cache` = `answer` `delegation`, `result` = `hit` `miss` `error` | |
| `walnut_cache_operation_seconds` | `cache`, `op` = `get` `insert` `cleanup` | Time in a SQLite cache call, connection wait included |
| `walnut_sqlite_connection_wait_seconds` | | Time to get a connection |
| `walnut_cache_cleanup_failures_total` | `cache` | |

### Server (`server/`)

| Metric | Labels | Meaning |
|---|---|---|
| `walnut_server_responses_total` | `rcode` | Responses sent |
| `walnut_server_unanswered_total` | | Requests which could not be answered at all |
| `walnut_recursion_requests_total` | `client` = `allowed` `denied`, `rd` = `set` `clear` | The gate's view |
| `walnut_recursive_fallback_total` | `result` = `local` `recursed` `refused` `error` | What the fallback did |

## Answering the open questions

Run for a while with realistic traffic, then:

**Retry timeout from SRTT** (and the default retry policy). How long do replies
take, and how often is a retry needed?

```promql
histogram_quantile(0.5,  sum by (le) (rate(walnut_nameserver_attempt_seconds_bucket{transport="udp",outcome="ok"}[1h])))
histogram_quantile(0.99, sum by (le) (rate(walnut_nameserver_attempt_seconds_bucket{transport="udp",outcome="ok"}[1h])))
sum(rate(walnut_nameserver_attempts_total{transport="udp",outcome="timeout"}[1h])) / sum(rate(walnut_nameserver_attempts_total{transport="udp"}[1h]))
histogram_quantile(0.9, sum by (le) (rate(walnut_exchange_tries_bucket[1h])))
```

If p99 of successful tries is far under the 2s per-try timeout, a derived
timeout would save a lot of dead waiting. If timeouts are a few percent, retry
tuning matters less than ordering.

**Source-address strictness.** Is the check rejecting real servers?

```promql
sum(rate(walnut_responses_invalid_total{reason="wrong_source"}[1d])) / sum(rate(walnut_nameserver_attempts_total{transport="udp"}[1d]))
```

A tiny, steady rate is forgery noise or the odd multi-homed server. To tell
which, look at the `debug` events (`dns.address` vs `source`): the same pair
recurring from a real zone's server is multi-homing; scattered sources are
spoofing. A large rate would justify a tolerance switch.

**Bailiwick violations as a trust signal.**

```promql
sum(rate(walnut_bailiwick_violations_total[1h])) / sum(rate(walnut_exchanges_total{outcome="ok"}[1h]))
sum by (section) (rate(walnut_bailiwick_removed_records_total[1h]))
```

Rare means servers are not sloppy and a strike policy would only punish
attackers. Common (a few percent) means a strike policy would demote half the
internet. `additional` dominating means mostly extra glue, which is harmless.

**One SQLite file or two (contention).**

```promql
histogram_quantile(0.99, sum by (le) (rate(walnut_sqlite_connection_wait_seconds_bucket[5m])))
histogram_quantile(0.99, sum by (le, cache, op) (rate(walnut_cache_operation_seconds_bucket[5m])))
```

A p99 wait of microseconds means sharing is fine. Milliseconds under load
means the caches are queueing behind each other (or behind cleanup), and
separate files would help. Note that `ConnectionManager::get` on a single
connection blocks on a mutex *inside an async task*, so a large wait here is
also stalling a runtime thread.

**Registry capacity.**

```promql
walnut_registry_nameservers
rate(walnut_registry_evictions_total[1h])
```

Evictions near zero: the capacity is generous. A steady eviction rate means
servers are being forgotten before they are reused, and SRTT never builds up.

**QNAME minimisation: cost and compatibility.**

```promql
sum by (event) (rate(walnut_qname_minimisation_total[1h]))
histogram_quantile(0.9, sum by (le) (rate(walnut_resolution_upstream_queries_bucket[1h])))
sum(rate(walnut_qname_minimisation_total{event=~"fallback.*"}[1h])) / sum(rate(walnut_qname_minimisation_total{event="shortened"}[1h]))
```

The fallback ratio is the share of short queries which servers got wrong.
Compare queries per resolution with minimisation on and off (a config switch)
to price it.

**Opportunistic DoT.** The metrics cannot say how many authoritative servers
speak TLS; that needs a trial. Run a profile with opportunistic TLS and
compare `walnut_nameserver_attempts_total{transport="tls",outcome="error"}`
and `walnut_nameserver_attempt_seconds{transport="tls",outcome="error"}` with
the successes: the first is how often it fails, the second what each failure
costs.

**Where time goes, and what serve-stale would buy.**

```promql
sum by (reason) (rate(walnut_resolution_failures_total[1h]))
sum by (outcome) (rate(walnut_upstream_replies_total[1h]))
sum(rate(walnut_cache_lookups_total{cache="answer",result="hit"}[1h])) / sum(rate(walnut_cache_lookups_total{cache="answer"}[1h]))
```

Failures dominated by `unreachable` or `no_servers` are the ones serve-stale
(RFC 8767) would paper over. `deadline` and `budget` point at limits that are
too tight.

**Coalescing effectiveness.**
`rate(walnut_coalesce_total{role="joined"}) / (rate(…{role="leader"}) + rate(…{role="joined"}))`.

## Audit: what was found and changed

The logging that existed before this was written for the authoritative server
and the stub client. For a recursor it had these problems:

- **`warn` on routine network failure.** A transport failure, an invalid
  response, a 0x20 mismatch, a bailiwick scrub and an EDNS version mismatch
  were all `warn`, and all can be caused by the internet or by a client. They
  are now `debug`, with metrics for the counting.
- **Unhandled task errors at `warn`.** A client could produce one per
  datagram. Now `debug`; a handler panic is `error`.
- **A per-attempt `info` span.** The `dns_request` span was `info`, so every
  upstream try created a span at the default filter. Now `debug`.
- **No outcome for a resolution.** There was a `resolve` span, but nothing said
  how it ended. There is now one `debug` event per resolution with result,
  queries, referrals and time.
- **Interpolated text where fields belong** (`"Write error: {error}"`). Now
  fields.
- **Inconsistent field names** (`zone`, `ns`, `servers` beside `dns.address`).
  Now all `dns.*`.
- **Nothing at `info`.** Lifecycle was a `println!`. Now `info` events, and a
  default filter so a server with `RUST_LOG` unset is not silent (the previous
  `from_default_env()` meant *errors only*).
- **No metrics at all.**

## Findings from the first run

Running `walnut-server` with recursion on a development machine with no IPv6
route and scraping `/metrics` showed the first cold lookup of `example.com`
taking about six seconds for four upstream queries, with three UDP timeouts and
three TCP "no route to host" errors. The root servers' IPv6 addresses were
being tried, timing out for the full per-try timeout, and then failing again
over TCP. Nothing is wrong with the result, but it is the clearest argument
for the SRTT work: a server which has failed should sort behind one which has
not, and a resolver without IPv6 connectivity should not pay a timeout per
IPv6 address before learning that. That is a decision (prefer addresses by
family from observed connectivity, or leave it to SRTT) which these metrics
can now track: `walnut_nameserver_attempts_total{outcome="timeout"}` against
`{outcome="ok"}` after the cache warms.
