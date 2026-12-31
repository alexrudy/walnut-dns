# DNSSEC plan: authoritative, pre-signed zones

Status: Phases 0 to 5 are implemented, apart from the admin API's use of the signer; the
CI job for the interop harness has not run yet. Operating instructions are in
[dnssec.md](dnssec.md).

## Scope

**In scope:** walnut-dns acts as an authoritative server for DNSSEC-signed zones.
Zones are signed when they are written, the signed data is stored in SQLite
alongside the ordinary records, and the server serves it from there.

**Out of scope (for now):**

- Validation: the resolver, recursor and client checking *other* zones' signatures.
  (`lookup_response` has a `TODO: Validate DNSSEC here`; that is a separate track.)
- Online (query-time) signing.
- DNS UPDATE for signed zones (see [Dynamic update](#dynamic-update)).
- RFC 5011 trust-anchor management, automated DS publication to a parent.

## Decisions

| Question | Decision |
|---|---|
| Scope | Authoritative signing only |
| Signing model | Pre-signed: sign on write, store RRSIG/NSEC/NSEC3 as data |
| Default algorithm | ECDSA P-256 / SHA-256 (algorithm 13) |
| Default key layout | One combined signing key (CSK); KSK/ZSK split as an option |
| Denial of existence | NSEC by default; NSEC3 also supported |
| Private key storage | In the database, encrypted at rest (see [Key storage](#key-storage)) |

A CSK is BIND's default policy with ECDSA P-256, and has only one rollover
procedure to build and operate.

The master key that encrypts the stored private keys is read from a file (see
[Key storage](#key-storage)).

## Current state

Verified by reading the code. The first point was also checked with a compile
probe.

- **Signing, serving and operating work.** Stored zones are signed by `ZoneSigner`,
  from the `walnut` command or the server's schedule. `DnsSecZone` can also sign a zone
  in memory, and be put in a `Catalog` itself.
- **`DnsSecZone::update` leaves memory stale.** It applies updates to a clone. The
  clone shares the journal, so changes can be persisted while the in-memory zone
  stays old.
- **ANAME answers are unsigned.** The address records are synthesized at query time,
  so a validator rejects them in a signed zone.

## Architecture

```
          write path (offline)                         read path (query time)
  ┌──────────────────────────────┐             ┌──────────────────────────────────┐
  │ zone load / admin API / CLI  │             │ Catalog -> LookupZone (any Zone) │
  │            │                 │             │   - answers (RRSIGs if DO)       │
  │            ▼                 │             │   - proofs selected from STORED  │
  │  ZoneSigner::sign(zone)      │   SQLite    │     NSEC/NSEC3 records           │
  │   - load keys (decrypt)      │ ─────────▶  │   - referrals w/ DS or no-DS     │
  │   - build NSEC/NSEC3 chain   │  (records + │   - AXFR includes everything     │
  │   - sign RRsets (cut-aware)  │   RRSIGs)   │                                  │
  │   - bump SOA serial          │             │ no private keys on this path     │
  └──────────────────────────────┘             └──────────────────────────────────┘
              ▲
   re-sign scheduler (before expiry)
```

Two principles:

1. **The read path only reads stored data.** It never holds private keys and never
   signs. A zone is "signed" if it has a DNSKEY RRset (and NSEC/NSEC3PARAM) at the
   apex, which is detected from the data, not from a flag on a wrapper type.
2. **One signing entry point.** `walnut zone load`, the admin API and the scheduler all call
   the same `ZoneSigner`, so no write path can leave stale signatures.

`ZoneSigner` should be synchronous and callable inside an open rusqlite
transaction. The admin API (`api/src/records.rs` on the `admin-api` branch) edits
zones that way.

Because proofs are selected from stored NSEC/NSEC3 records, selection works on
`Records + ZoneInfo` (`net/src/authority/denial.rs`), so `LookupZone` can use it for a
plain `Zone`.

## Key storage

Keys live in the database so that a zone and its keys move and back up together.
The cost is that a copy of the database is a copy of the signing keys, so the private
key column must be encrypted.

**Schema** (new migration `03.dnssec.sql`, appended to `MONARCH` in
`database/mod.rs`; `02` is already the delegation cache):

```sql
CREATE TABLE IF NOT EXISTS dnssec_key (
    id          STRING  NOT NULL PRIMARY KEY,
    zone_id     STRING  NOT NULL REFERENCES zone (id) ON DELETE CASCADE,
    role        INTEGER NOT NULL,   -- 1 = KSK, 2 = ZSK, 3 = CSK
    algorithm   INTEGER NOT NULL,   -- DNSSEC algorithm number (13 default)
    key_tag     INTEGER NOT NULL,
    public_key  BLOB    NOT NULL,
    private_key BLOB    NOT NULL,   -- ciphertext
    nonce       BLOB    NOT NULL,
    kek_id      STRING  NOT NULL,   -- which master key sealed this row
    state       INTEGER NOT NULL,   -- published / active / retired
    created_at  STRING  NOT NULL,
    activate_at STRING,
    retire_at   STRING,
    delete_at   STRING
);

CREATE TABLE IF NOT EXISTS zone_dnssec (
    zone_id        STRING  NOT NULL PRIMARY KEY REFERENCES zone (id) ON DELETE CASCADE,
    enabled        BOOLEAN NOT NULL,
    nx_proof       INTEGER NOT NULL,  -- 1 = NSEC (default), 2 = NSEC3
    nsec3_salt     BLOB,
    nsec3_iters    INTEGER,
    nsec3_opt_out  BOOLEAN,
    sig_validity   INTEGER NOT NULL,  -- seconds
    resign_before  INTEGER NOT NULL   -- re-sign when this close to expiry, seconds
);
```

The cascade is only safe once replacing a zone keeps its row (Phase 0). Without
that, a reload destroys the keys while the parent still publishes the DS, and the
zone fails validation.

`resign_before` must be less than `sig_validity`, and larger than the longest TTL in
the zone plus the scheduler interval. Check this when the settings are written.

**Encryption.** Seal each private key with AEAD (AES-256-GCM, via the ring /
aws-lc-rs dependency that `dnssec-*` already pulls in), binding the key `id` and
`zone_id` as associated data so a ciphertext cannot be moved between rows. Keep
plaintext only in `Zeroizing` buffers (already used by `DnsKey`).

**Master key source.** A key file, mode 0600 or 0400, named by `--master-key-file` and
by `master_key_file` in the server configuration. It keeps the key off the database's
backup path. `KeyProvider` (`seal` / `unseal`) is the boundary at which an external KMS
or HSM could be added without schema changes. An environment variable was rejected: it
leaks through process listings and crash dumps.

## Phases

Sizes are relative: S (a day or less), M (a few days), L (a week or more).

### Phase 0 - Persistence and zone identity (M) - done

RRSIGs are attached to the RRset they cover (`Zone::attach_rrsig`), replacing a zone
keeps its row (`ZonePersistence::replace`), and `walnut zone load` reuses the ID of the
zone it replaces (`SqliteStore::load`).

Files: `net/src/database/{mod,zone,record}.rs`, `net/src/bin/walnut/zone.rs`,
`proto/src/rr/zone.rs`.

- **Attach RRSIGs on load** to the RRset named by their `type_covered`, including at
  CNAMEs. No `RRSIG` RRset should exist in a loaded `Zone`.
- **Keep the zone row on replace.** `CatalogStore::upsert` updates zones in place and
  deletes only rows which are not in the new set.
- **Make `walnut zone load` replace** the zone of the same name, reusing its ID.

**Done when:** tests show that sign, store, reload, re-sign, reload leaves one
current signature per RRset and signing key, and that replacing or reloading a zone
keeps rows which reference it.

### Phase 1 - Interop harness (S-M) - done

Checks our signed zones against independent implementations, not against our own
parsing. Files: `net/tests/dnssec_interop/`, and the `dnssec` job in CI.

- A fixture zone covering: apex, a plain host, a wildcard, an empty non-terminal, a
  secure delegation (with DS), an insecure delegation (no DS), glue, a CNAME. It is
  served from SQLite, with both NSEC and NSEC3.
- Zone checks: BIND `dnssec-verify` and `ldns-verify-zone` on an AXFR of the zone.
- Answer checks: `delv` with the zone's DNSKEY as a trust anchor. Apple's `delv`
  cannot do ECDSA; use the one from Homebrew's `bind`.
- Resolver checks: `unbound-host`, with the DS as its trust anchor and the parent and
  children on separate servers.
- Referral checks: the record types in the authority section, from `dig`. A resolver
  cannot follow a referral to a server which is not on port 53, so no independent
  validator sees our referrals; it fetches DS with a query of its own.
- A missing tool skips the test locally and **fails it in CI**.
- Known failures are `#[ignore]`d, labelled with the phase which fixes them. That
  phase removes the `ignore`.

**Done when:** the harness runs against a signed zone loaded from SQLite and reports
its known failures. The expected results of the ignored tests were checked by hand
against the same zone signed and served by BIND 9.20. Outstanding: confirm that the CI
job passes.

### Phase 2 - Signing correctness (M) - done

The signing pass is in `net/src/authority/dnssec/sign.rs`; keys and roles are `DnsKey`
and `KeyRole` in `net/src/database/dnssec.rs`.

- Default to ECDSA P-256 (algorithm 13); generation via `EcdsaSigningKey::generate_pkcs8`.
- **Key roles.** A CSK (flags 257) signs everything. In split mode the KSK (flags 257)
  signs only the DNSKEY RRset and the ZSK (flags 256) signs everything else. The signer
  reads the role from the flags: for each algorithm, keys without the SEP flag sign
  everything but DNSKEY, and either kind signs everything if it is the only kind.
- **Cut-aware signing.** Do not sign the NS RRset at a delegation or glue below it;
  do sign DS. Do not sign or create NSEC records for names occluded below a cut
  (other than glue / the cut itself).
- **NSEC/NSEC3 at cuts.** The type bitmap at a delegation is `NS, [DS,] RRSIG, NSEC`.
  With NSEC3, an insecure delegation has no RRSIG bit.
- **NSEC/NSEC3 TTL** is the lower of the SOA TTL and SOA MINIMUM (RFC 9077).
- **Remove stale data** on each run: old signatures, DNSKEYs no longer in the key set,
  and the previous chain when switching between NSEC and NSEC3. Disabling DNSSEC
  removes all of it. A zone which has a DNSKEY RRset but is given no keys is an error,
  not stripped.
- **Separate signature validity from TTL** in `DnsKey`/`DnssecSigner` (config:
  `sig_validity`, default e.g. 14 days).
- **Back-date inception** (e.g. one hour) to tolerate clock skew.
- **NSEC3 defaults per RFC 9276:** 0 additional iterations, empty salt, opt-out off.
  NSEC3PARAM kept in sync. (NSEC remains the default.)
- SOA serial handling: one bump per signing run, then signed with the new serial.
- **Fix `DS::from_key`,** which computes the key tag over the public key alone, not the
  DNSKEY RDATA (RFC 4034 appendix B). Its DS records do not match their keys.

**Done when:** `dnssec-verify` and `ldns-verify-zone` both pass on an AXFR of the
fixture zone, for both NSEC and NSEC3. `dnssec-verify` alone is not enough: it accepts
signed glue.

### Phase 3 - Serve it correctly (M-L) - done

Files: `net/src/authority/{denial,mod,lookup}.rs`, `net/src/catalog/mod.rs`,
`net/src/{lookup,server/mod}.rs`.

- **Rewrite proof selection** over `Records + ZoneInfo` (see Architecture). Detect
  "signed" from stored data.
- **Stop dropping DNSSEC records.** `QueryLookup::authority_records()` must keep RRSIG,
  NSEC and NSEC3 in the authority section (still only when DO is set).
- **Negative responses** (when DO is set):
  - NXDOMAIN: SOA + RRSIG(SOA), NSEC covering the name, NSEC covering the wildcard at
    the closest encloser (NSEC3: closest-encloser proof).
  - NODATA: SOA + RRSIG, plus the NSEC (or matching NSEC3) whose bitmap lacks the type.
  - NODATA at an empty non-terminal: with NSEC it has no record of its own, so send
    the NSEC that covers it.
  - Wildcard NODATA: proof that the name does not exist, plus the wildcard's bitmap.
- **Wildcard answers.** Return the wildcard's RRSIG under the query name (the RRSIG
  `labels` field already records the wildcard), plus the NSEC proof that no closer
  name exists. Replace the current behaviour where `with_name` clears the RRSIGs.
  This also applies to wildcards reached through a CNAME chain.
- **Referrals.** Secure delegation: DS + RRSIG(DS). Insecure: the NSEC (or opt-out
  NSEC3) proving no DS.
- **DS at a child apex.** When the server hosts both parent and child, answer the DS
  query from the parent. Today it routes to the child.
- **Explicit `RRSIG` queries** gather the signatures attached to every RRset at the
  name.
- **NSEC3 owner names** must not make a query for the hash name look like an
  existing name.
- **Additional section** includes RRSIGs only when DO is set.
- **AXFR** includes RRSIG/NSEC/NSEC3/DNSKEY regardless of DO.
- **Where proofs travel.** A lookup which finds records carries them in
  `LookupRecords::proofs`; for one which does not, the catalog asks
  `Lookup::denial_of_existence`. These replace `Update::get_nsec_records` and
  `get_nsec3_records`, which are gone.
- **CNAME chains** which end at a missing name or type in the zone carry the SOA and the
  proof. The response code stays `NOERROR`. A chain stops at a delegation.
- **DS routing** uses the parent only if it delegates the name; any other zone above
  would deny that the name exists.
- **Without DO,** `ValidateLookup` also removes RRSIG/NSEC/NSEC3 from the authority
  section of cached and recursive answers.
- **`ANY` with the HINFO policy** answers as `minimal` in a signed zone when DO is set,
  since a made-up HINFO cannot be signed.
- **Opt-out** wildcard answers validate as insecure, not secure
  ([RFC 5155 section 9.2](https://datatracker.ietf.org/doc/html/rfc5155#section-9.2)).

**Done when:** `delv` validates positive, NXDOMAIN, NODATA and wildcard answers from
the running server, the validating resolver accepts both kinds of referral, and
`dig +dnssec` shows the expected sections.

### Phase 4 - Operate it (L) - done, except the admin API

Files: `net/src/database/{keys,signer}.rs`, `net/src/migrations/03.dnssec.sql`,
`net/src/bin/walnut/{dnssec,zone}.rs`, `net/src/bin/server/signing.rs`.

Differences from the plan below:

- `DnsSecStore` is removed.
- Retiring a key stops it signing at once, and keeps it published until its signatures
  have left caches. A `dnssec` metric and log line report each scheduled signing.
- The schedule does not notice records written by other means: every write must go
  through `ZoneSigner`. `SqliteStore::load` refuses to overwrite a signed zone, but
  `CatalogStore::upsert` and `CatalogManager::insert` do not check.

- **Key storage:** migration `03.dnssec.sql`, `KeyProvider` trait, AEAD sealing,
  `DnsSecKeyStore` (replaces `DnsSecStore`'s in-memory key list).
- **`ZoneSigner`:** the single sign entry point. Loads zone + keys, rebuilds the NSEC or
  NSEC3 chain, signs, bumps the serial, persists in one transaction. Incremental
  re-signing of changed RRsets is a later optimisation; full re-sign first.
- **Concurrent writers.** The CLI, API and scheduler all rewrite whole zones, so each
  takes its transaction with `BEGIN IMMEDIATE` before reading.
- **Re-sign scheduler:** a server task that re-signs the whole zone when any signature
  is within `resign_before` of expiry, and on key-state changes. Report the earliest
  expiry and any signing failure through telemetry.
- **`walnut zone` commands:** `dnssec enable|disable <zone>`, `dnssec key generate|list|retire`,
  `dnssec sign <zone>`, `dnssec status <zone>` (signature expiry, key states),
  `dnssec ds <zone>` (DS records, SHA-256, plus CDS/CDNSKEY text to give to the registrar).
  Disabling a zone whose parent may still publish a DS requires confirmation.
- **Wire `walnut zone load`** to sign when the zone has DNSSEC enabled, and to reject
  or strip RRSIG/NSEC/NSEC3 records supplied in the zone file.
- **Admin API (on the `admin-api` branch).** Any record edit to a signed zone must go
  through `ZoneSigner`, in the same transaction as the edit.
- **`DnsSecStore`:** remove it, or reduce it to a thin wrapper over the new key store.
  It can be put in a `Catalog`, but it never signs.

**Done when:** an operator can enable DNSSEC on a zone, get a DS record, edit a record
through the CLI/API, and see a validating resolver (`delv`) keep working with no
manual signing step, including after the original signatures would have expired.

### Phase 5 - Key rollover

Implemented in `net/src/database/rollover.rs`.

- CSK and KSK: double-signature rollover
  ([RFC 6781 section 4.1.2](https://datatracker.ietf.org/doc/html/rfc6781#section-4.1.2)).
  `dnssec key rollover` adds the new key, the operator replaces the DS at the parent, and
  `dnssec key ds-published` schedules removal of the old key.
- ZSK (split mode only): pre-publish rollover, run by the signing schedule.
- `activate_at` is when validators can be relied on to have a key, `retire_at` when it
  stops signing and `delete_at` when it is unpublished. No schema change was needed.
- Rollover to another algorithm, or between a combined key and split keys, is not
  supported. Nothing starts a rollover on a timer.

## Dynamic update

`DnsSecZone::update` applies the update to a clone, `Catalog::update` is dead code,
and plain zones answer `NOTIMP`. Dynamic update is out of scope here. Until it is
built: either make it return `NOTIMP` explicitly for signed zones, or fix the clone
bug and route successful updates through `ZoneSigner`. The opcode router already
answers `NOTIMP` for UPDATE, so nothing is exposed today.

## Risks and open questions

- **Master key handling** is the main security decision; see above.
- **Database backups contain the (encrypted) keys.** The master key must not be backed
  up with the database.
- **Full re-sign cost** is O(zone) per change. Fine for small zones; revisit if zones
  grow.
- **Query cost.** Each query loads the whole zone from SQLite, and signing makes a
  zone several times larger. For 1,000 names (release build, in-memory database) a query
  with DO takes about 3.5 ms unsigned and 13 ms signed, with NSEC or NSEC3. Negative
  answers cost the same as positive ones, so it is the load, not the proof selection.
  Loading only the RRsets a query needs is the fix if this matters.
- **Secondaries.** A signed zone transferred by AXFR carries its signatures. Whether
  secondaries re-sign or serve as-is is not addressed here.
- **Response sizes.** DNSSEC responses are larger. TCP serving and EDNS-aware UDP
  truncation are already in place; ECDSA P-256 keeps signatures small.
- **Existing zones** with no DNSSEC columns/rows must keep working: the migration is
  additive and `zone_dnssec` defaults to disabled. Databases where a zone was loaded
  twice before Phase 0 hold duplicate zone rows until it is loaded again.
- **Behavioural change risk:** `authority_records()` keeps more record types once DO is
  set; check cache and client code paths that use `QueryLookup`.

## Acceptance

DNSSEC is "complete" for this scope when, on the fixture zone loaded from SQLite, with
NSEC and with NSEC3:

1. `dnssec-verify` (or `ldns-verify-zone`) passes on an AXFR.
2. `delv` validates a positive answer, NXDOMAIN, NODATA and a wildcard answer from
   `walnut-server`, and a validating resolver accepts a secure and an insecure
   referral, using only the DS as the trust anchor.
3. The zone survives a reload, a re-sign cycle and a key rollover without a
   validation failure.
4. No private key material appears in logs, in `Debug` output, or unencrypted in the
   database file.
