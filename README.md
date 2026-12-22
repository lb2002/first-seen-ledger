# First Seen ledger

Public proof of *when* First Seen flagged a malicious package. Every flag is committed as a salted SHA-256 hash the
moment it is raised; the package name is revealed once a public advisory or a Hugging Face takedown confirms it, or when we file a public OpenSSF report ourselves.

## How to verify

**In 30 seconds, in the browser:** open the [finds page](https://lb2002.github.io/first-seen-ledger/), click
*Proof page* next to a find. It shows upload, our flag, the signed and Bitcoin timestamps and the advisory on one
timeline, recomputes the commitment in your browser, and *check in Bitcoin now* asks two block explorers live.
It says **Lead proven** only when an independent timestamp is earlier than the advisory.

**Which advisory time:** the headline lead is measured against the moment the advisory became **public in OSV**: the
earliest `import_time` of its sources (`malicious-packages-origins`, read live from api.osv.dev and OSV's GCS export, or
the feed's `osv_public_at`). Shown second is the lead over OSV's `published` time, which OSV dates back to the earliest
detection among its sources and can move earlier when a source is merged in later (on 18 Dec MAL-2026-22004 moved from
20:06 to 18:30 UTC when OpenSSF Package Analysis was imported). For pyhrev200 that is 2.5 h before the public advisory
and 21 min before OpenSSF's automated analysis. All tools read several copies and use the earliest time of each kind.
Date-only advisories (RustSec) count from 00:00 UTC of that day.

**Every proof at once, no install:** [verify.html](https://lb2002.github.io/first-seen-ledger/verify.html?run) checks all
published finds in your browser: commitment hash and batch, both RFC 3161 tokens (CMS signature and certificate
chain up to the DigiCert Trusted Root G4 / USERTrust RSA root keys, via WebCrypto), Bitcoin at two explorers, and the
advisory time live from OSV. Validity periods and revocation of the TSA certificates are checked only by `verify.mjs`
(openssl).

**From a terminal (Node 18+, nothing to install):**

```sh
curl -sLO https://raw.githubusercontent.com/lb2002/first-seen-ledger/main/verify.mjs
node verify.mjs pyhrev99        # one package; --all for every revealed find; --batches for every batch proof
```

It checks, without trusting us:

1. **Commitment**: `sha256(salt || record)` equals the published commitment (the record holds package, version, flag time).
2. **Batch**: the commitment is a line of a batch file under `commitments/`.
3. **Bitcoin** (trustless): the batch's `.ots` OpenTimestamps proof leads to a Bitcoin block whose merkle root
   mempool.space and blockstream.info report. The block time is the latest moment the batch can have existed.
4. **RFC 3161** (to the second): tokens signed by DigiCert and Sectigo (`.digicert.tsr`, `.sectigo.tsr`), verified
   with `openssl ts -verify` against your system's CA bundle when OpenSSL is installed.
5. **Advisory time**: fetched live from api.osv.dev, then AHEAD (lead proven) or LATER (existence proven only).

Without Node: drop a batch `.txt` and its `.ots` on [opentimestamps.org](https://opentimestamps.org), or run
`openssl ts -verify -data <batch>.txt -in <batch>.txt.digicert.tsr -CAfile /etc/ssl/certs/ca-certificates.crt`.

**When a service is down**, the checks degrade, never silently pass:

| Down | What you see |
|---|---|
| one block explorer | Bitcoin OK from the other one, marked "other explorer unreachable"; run again for two |
| both explorers | WAIT "block explorers unreachable"; the signed timestamps still verify offline |
| an explorer disagrees | FAIL "reported a different merkle root: proof NOT confirmed" |
| OpenTimestamps calendars | nothing to verify changes (calendars are only needed to upgrade new proofs) |
| api.osv.dev | the advisory time is taken from the ledger and labelled as such |
| OpenSSL missing | tokens are parsed and matched to the batch, signature marked "not checked" |
| batch or proof edited | FAIL: the file no longer matches its proof |

RustSec advisories carry only a date. Those count from 00:00 UTC of that day, so a same-day timestamp is never
called a lead.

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
