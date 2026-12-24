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
  transaction, with a serial above the one being served.
- **Checking it:** `dnssec status <zone>` shows when signatures expire. The server exports
  `walnut_dnssec_signature_expiry_seconds` and `walnut_dnssec_signings_total`; alert when
  the first is less than a few days ahead, or the second reports errors.
- **Other commands:** `dnssec ds` prints DS, CDS and CDNSKEY records again, `dnssec sign`
  signs now, and `dnssec key list|generate|retire` manages keys.

## Settings

`dnssec enable` can be run again to change them; what is not mentioned stays.

| Option | Meaning | Default |
|---|---|---|
| `--split` | A key signing key and a zone signing key, instead of one combined key | combined |
| `--nsec` / `--nsec3`, `--opt-out` | How names are shown not to exist | NSEC |
| `--sig-validity` | How long signatures last | 14 days |
| `--resign-before` | Sign again when this close to expiry | half the validity |

`--resign-before` must exceed the longest TTL in the zone by more than an hour.

## Stopping, and changing keys

Remove the DS record at the parent and wait for it to leave caches **before** running
`dnssec disable <zone> --yes`. The keys are kept, so enabling again gives the same DS.

Key rollover is not automated yet. To replace the key a DS refers to: `dnssec key
generate`, add the new DS at the parent beside the old one, wait for the old DS set to
expire from caches, then `dnssec key retire <zone> <tag> --yes`. A retired key stays in the
DNSKEY RRset until signatures made with it have expired from caches.
