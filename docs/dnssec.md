# Signing zones with DNSSEC

walnut-dns can sign the primary zones it serves. Signatures are made when a zone changes,
stored in the database beside the records, and renewed by `walnut-server` before they run
out. Build both binaries with `--features cli,dnssec-ring` (or `dnssec-aws-lc-rs`).

## Setting up

1. Make the master key, which encrypts the signing keys stored in the database. Keep it
   out of the database's backups, with mode 0600. Losing it means losing the signing keys.

   ```sh
   walnut master-key /etc/walnut/master.key
   ```

2. Load the zone as a primary, and sign it. This prints the DS records.

   ```sh
   walnut zone --db zones.db load example.com.zone example.com. --type primary
   walnut zone --db zones.db --master-key-file /etc/walnut/master.key \
       dnssec enable example.com.
   ```

3. Tell the server to keep it signed:

   ```toml
   [dnssec]
   master_key_file = "/etc/walnut/master.key"
   interval = "1m"
   ```

4. Check that the server answers with signatures (`dig +dnssec`), and only then give the
   DS record to the parent zone, usually through your registrar. From that point,
   resolvers reject the zone if it is not correctly signed.

## Day to day

- **Editing a zone:** load it again, passing `--master-key-file`. It is signed in the same
  transaction, with a serial above the one being served. `walnut-api` does the same for
  each edit, if it is given the master key: see [its README](../admin/README.md#dnssec).
- **Checking it:** `dnssec status <zone>` shows when signatures expire. The server exports
  `walnut_dnssec_signature_expiry_seconds` and `walnut_dnssec_signings_total`; alert when
  the first is less than a few days ahead, or the second reports errors.
- **Other commands:** `dnssec ds` prints DS, CDS and CDNSKEY records again, `dnssec sign`
  signs now, and `dnssec key list|rollover|generate|retire` manages keys (see below).

## Settings

`dnssec enable` can be run again to change them; what is not mentioned stays.

| Option | Meaning | Default |
|---|---|---|
| `--split` | A key signing key and a zone signing key, instead of one combined key | combined |
| `--nsec` / `--nsec3`, `--opt-out` | How names are shown not to exist | NSEC |
| `--sig-validity` | How long signatures last | 14 days |
| `--resign-before` | Sign again when this close to expiry | half the validity |

`--resign-before` must exceed the longest TTL in the zone by more than an hour, so that no
signature runs out while it is cached. Loads and edits which would break this are refused.

## Changing keys

Keys are replaced without a break in validation: a new key is published before anything
depends on it, and the old one stays until nothing cached needs it. Start with:

```sh
walnut zone --db zones.db --master-key-file /etc/walnut/master.key \
    dnssec key rollover example.com. <csk|ksk|zsk>
```

`dnssec key list` shows when each key starts and stops signing. Caches are assumed to have
a change after the longest TTL in the zone plus an hour.

**A zone signing key** needs nothing more. The new key is published, `walnut-server` signs
with it once caches have it, and removes the old one once its signatures have left them.
This needs the server's `[dnssec]` schedule to be running.

**A key signing key or combined key** is one the parent's DS refers to, so it takes your
help. Both keys sign from the start.

1. Wait until the time the command printed.
2. At the parent, replace the old DS with the new one.
3. When every one of the parent's servers answers with the new DS, run:

   ```sh
   walnut zone --db zones.db --master-key-file /etc/walnut/master.key \
       dnssec key ds-published example.com. <new tag> --ds-ttl 2days
   ```

   `--ds-ttl` is the TTL of the parent's DS record. The old key is removed that long
   afterwards. Do not run this early: the zone would stop validating.

To abandon a rollover before changing the parent's DS, retire the new key:
`dnssec key retire <zone> <new tag> --yes`.

If a key is compromised, roll it over, then `dnssec key retire <zone> <old tag> --yes`
once its replacement is usable. `--yes` does not wait for caches, so some resolvers may
reject the zone for a while; for a KSK or CSK, the parent must already publish the new DS.

Changing the algorithm, or between a combined key and split keys, is not supported.

## Turning DNSSEC off

Remove the DS record at the parent and wait for it to leave caches **before** running
`dnssec disable <zone> --yes`. The keys are kept, so enabling again gives the same DS.
