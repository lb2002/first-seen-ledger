# First Seen ledger

Public proof of *when* First Seen flagged a malicious package. Every flag is committed as a salted SHA-256 hash the
moment it is raised; the package name is revealed only after OSV confirms the find.

## Check a find yourself (one command, Node 18+, no install)

```sh
curl -sLO https://raw.githubusercontent.com/lb2002/first-seen-ledger/main/verify.mjs && node verify.mjs pyhrev99
```

`node verify.mjs --all` checks every revealed find, `node verify.mjs --batches` lists every batch proof.
It runs the same checks inside a clone of this repository, reading the local files.

What it checks, without trusting us:

1. **Commitment**: `sha256(salt || record)` equals the published commitment (the record holds package, version, flag time).
2. **Batch**: that commitment is a line of a batch file under `commitments/`.
3. **Bitcoin** (trustless): the batch's `.ots` OpenTimestamps proof leads to a Bitcoin block whose merkle root
   **mempool.space and blockstream.info both confirm**. The block time is the latest moment the batch can have existed.
4. **RFC 3161** (seconds-precise): signed timestamp tokens from DigiCert and Sectigo (`.digicert.tsr`, `.sectigo.tsr`),
   verified with `openssl ts -verify` when OpenSSL is installed.
5. **OSV**: the advisory's publish time, fetched live from api.osv.dev, and the proven lead.

No Node? Drop the batch `.txt` and its `.ots` on [opentimestamps.org](https://opentimestamps.org), or run
`ots verify commitments/<day>/<time>.txt.ots` with the official client.

## Files

- `commitments/<day>/<time>.txt`: one commitment per line; `.ots` = OpenTimestamps proof (forked to up to 4 calendars),
  `.digicert.tsr` / `.sectigo.tsr` = RFC 3161 tokens (batches from 17 Dec 2026 on).
- `proofs.json`: status of every batch (Bitcoin block and time verified at two explorers, or pending), updated hourly.
- `revealed/*.jsonl`: salt + record for finds OSV confirmed.
- `feed.json`: hashed open flags for the First Seen apps, plus the revealed finds.
- `verify.mjs`: generated from `monitor/ots.mjs`, `monitor/tsa.mjs` and `monitor/verify-cli.mjs` in the First Seen repository.

## Honest limits

- Bitcoin proves "existed before block N". Public calendars batch submissions, so the block is often 1 to 3 hours
  after the flag. For short leads that is later than the advisory; the RFC 3161 tokens then carry the precise time
  (they rely on DigiCert and Sectigo, the timestamp authorities code-signing uses).
- Batches before 17 Dec 2026 have no RFC 3161 tokens and were stamped on one calendar only.
- 4 confirmed finds from 16 Dec (pyhrev100 0.0.1, pyhrev101 0.0.5 to 0.0.7) were never stamped: a monitor restart
  dropped them before their batch. Their records are revealed but carry no time proof. This cannot happen any more:
  pending commitments are now written to disk and batched within about a minute.
