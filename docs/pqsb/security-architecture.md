# Deterministic PQSB security architecture proposal

Historical design record: the later [v2 recovery and authority policy](recovery-v2.md)
supersedes account-discovery and new-enrollment assumptions here. Consult
[the execution plan](plan.md) for implemented features and remaining gates.

Status: design for review, incorporating the deterministic-wallet, watch-only
web app and PSBT-over-BBQr amendment. **This document does not enable production
creation, funding, signing or export.** It replaces the earlier nonrestorable
random-root proposal. Key recovery and safe signing authorization are distinct;
deterministic derivation does not solve one-time state recovery. This is not an
independent cryptographic audit.

Device functionality belongs to `orangepillz/firmware`; the companion belongs to
`orangepillz/PQSB`, extending the existing
`pqai-btc-everything/implementation-app/tools/pqsb_app.py` and supporting modules.
The protocol reference is EspressoSystems/PQSB commit
`944bc932151ea61bfd4774b6855a36a2b96b62bb`, specifically `implementation-app`, not
older snapshots. [plan.md](plan.md) tracks linked PRs, repository ownership,
selected commits, compatible commit pairs and review outcomes.

The coordinated C0 protocol specification in the PQSB fork will be authoritative
for exact derivation and wire encodings. This document sets requirements and
proposes mechanisms; it does not establish a competing exact specification.
Both repositories must identify the same immutable specification version/hash
and run matching interoperability fixtures. Released derivation versions must
never silently change.

## Constructions, networks and security meaning

| Construction | Networks | Published profiles | Default | Funding/submission |
| --- | --- | --- | --- | --- |
| SegWit P2WSH with pins | Mainnet and regtest | 64,72,80,87,88,95 | 80 | P2WSH address; ordinary relay intended and separately tested |
| Legacy, advanced | Mainnet and regtest | 92,100,108,116,124,132,140 | 124 | Bare-script funding and spend; both nonstandard and require an accepting miner |

These are proposed profiles, subject to complete verification and Q feasibility.
Lower classical-work profiles require deliberate selection and accurate display;
the reference recommends SegWit 80 or higher for real value. Reduced-work test
overrides are distinct profiles and must be rejected on mainnet. No parameter
may be weakened to shorten device searches. The custom public 91-bit spend is
an offline verification fixture, not an ordinary selectable profile.

Level numbers describe upstream **classical forgery-work estimates** after one
disclosure, under its hash, script and one-use assumptions. They are not
guaranteed quantum security bits or an independent recommendation about safe
value. Quantum search and unproved script-conformance assumptions remain
relevant. Ordinary cosignatures do not justify exposing PQSB secret pools.
Consensus rules and the signature construction remain unchanged.

SegWit profiles use `(positions,commitments,pins)=(9,79,4)` except 87 and 95,
which use `(8,88,6)`. Exact lengths are `(58,59×8)`, `(57,59×8)`, `(56,59×8)`,
`(55,59×7)`, `(55,59×8)` and `(55,58,59×6)` respectively. Arrangement cutoffs
are 120 for nine positions and 2 for eight. Legacy's exact lengths, vector
sizes, auxiliary-list size and subset sizes are pinned by
`qsb2/legacy_four.py:46–54`. Every parameter forms part of profile identity;
changing parameters while retaining a level label is forbidden.

Bind `BTC`/`BitcoinMain` or `XRT`/`BitcoinRegtest` into derivation, wallet records,
PSBT metadata, change, exports and device approval. Check `bc`/`bcrt` encoding
where applicable. Raw transactions contain no network identifier; funding bytes
alone do not prove confirmation or unspent status. Mainnet functionality must
be implemented and verified offline. No real funding/broadcast is authorized.

## Deterministic secret derivation

Every vault's long-term secret material is recoverable from the active BIP39
mnemonic and passphrase plus documented public coordinates. **No device-only
entropy, random salt, extra secret backup or independently random vault root
may be required.** Device identity may bind local authorization records but must
not alter recovered keys, commitments, scripts or addresses.

The derivation input is the **64-byte BIP39 binary seed**, using the standard
mnemonic/passphrase normalization and stretching rules. It is not mnemonic
entropy, an xprv/private scalar or an xpub. In the current firmware,
`SensitiveValues.raw` contains mnemonic entropy for word wallets; do not mistake
it for the BIP39 binary seed. Compute PQSB derivation within a narrowly scoped
sensitive-value lifetime, before that binary seed is cleared. Do not retain
seeds/passphrases in general settings, logs, host files or public exports.

Use a versioned domain-separated hash construction, with HMAC-SHA512 a proposed
suite. C0 must fix exact domain bytes, integer widths/byte order, field ordering,
normalization, stream/counter behavior and overflow handling. Separate networks,
constructions, full parameter profiles, accounts, receive/change roles, vault
indexes, scalar-vector identities and secret purposes. Domain-separated streams
cover scalar selection, shuffling, auxiliary secrets, cosigner keys, public
wallet identity and local-record authentication. Derivation must remain
independent of private material recoverable from exposed BIP32 public branches.
An xpub is never a PQSB derivation source.

An active XPRV/raw-master import without its BIP39 origin cannot supply this
amendment's required derivation input. Reject that context for this BIP39 PQSB
profile while preserving ordinary Bitcoin wallet behavior. Support active BIP39
passphrases and BIP39 temporary wallets explicitly. The same binary seed reached
through different activation paths must share the same vault identity and
one-time history; a temporary/persistent mode switch is not another allowance.

Concrete integration work is required: `SecretStash.decode` computes the BIP39
binary seed and clears it before returning entropy and an HDNode
(`shared/stash.py:140–150`). `calc_bip39_passphrase` converts a passphrase wallet
to an encoded XPRV (`shared/seed.py:1151–1165`), so `pa.tmp_value` alone cannot
recover that binary seed. Capture a domain-separated PQSB derivation context
before the wipe, or recompute from the mnemonic/passphrase within an explicitly
managed sensitive operation. Carry its BIP39-origin binding alongside the active
wallet and clear it on wallet/passphrase switch, temporary exit, logout and
failure. A missing context requires safe re-entry/recomputation, never fallback
to XPRV-derived secrets. Do not reject legitimate BIP39 passphrase wallets merely
because their ordinary-wallet runtime representation is an XPRV. This context
must be reproducible solely from BIP39 inputs; it adds no independent secret or
random salt. Its lifetime and cancellation behavior require regression tests.

C0 must specify unbiased bounded sampling (rejection before reduction), uniform
Fisher–Yates or another precisely defined uniform shuffle, purpose-separated
streams and deterministic retry order. Never use an unqualified hash-mod-order
shortcut. For the reference's scalar distribution, with curve order q and
loosest short-signature length D, let:

```
L = 2^(8*(D-28)-1) - 1
lo = L+1
hi = (q-1)/2 - L
width = floor((hi-lo+1)/n)
spread = width - 2*L - 1
```

Require `spread >= 2^200`. Shuffle the n cell numbers, then sample each scalar
as `lo + cell*width + uniform_below(spread)`. Validate low-s bounds, distinct
commitments and separation of all signed acceptance windows. Preserve the
reference's opening encoding, including SIGHASH_ALL. SegWit commitments are
HASH160(opening). Deterministic rare-event retry rules must be specified and
covered by forced-rejection fixtures, not left to implementation discretion.

Legacy uses separately derived scalar vectors and 32-byte auxiliary secrets.
Preserve its rejection of duplicate commitments and commitments that parse as
strict DER signatures, including the sighash byte, under the pinned
`script.is_strict_der` contract (`legacy_four.py:84–109`). Scalar commitments
use SHA1(opening); auxiliary commitments use HASH160(SHA256(secret)). Preserve
the auxiliary hash-chain openings, dummy signatures and component-specific
rules. C0 fixes vector/entry iteration order, shared duplicate-set behavior,
retry counters, and the exact strict-DER predicate. Derive each cosigner
uniformly in `1..q-1` from its independent purpose stream.

Public wallet identifiers must be deterministic, domain-separated hash outputs
bound to the complete public wallet coordinates. A 32-bit master fingerprint is
insufficient. Public identifiers are not secret entropy. Keep historical
versions reproducible across upgrades; reject unsupported versions rather than
deriving a new interpretation of old coordinates.

Publish matching **nonproduction** vectors in both repositories for the BIP39
input, intermediate derivation outputs, scalar pools, Legacy auxiliary secrets,
cosigner keys, commitments, scripts and addresses. Cover every profile/network,
passphrase separation, receive/change/accounts/indexes, rejection/shuffle cases
and historical versions. Production watch-only mode never runs these secret
operations. Deterministic test secrets must never be funded.

## Finite public wallet export and watch-only companion

One versioned format contains wallet identity, derivation/profile versions,
network, construction, account and indexed receive/change coordinates, plus
public commitments/cosigner keys and data needed to reconstruct scripts and
addresses. **Exclude seed/xprv/root material, openings, scalar tables, pin tags
and secret-bearing solver data.** Only finalized approved transactions may
contain their intentionally selected disclosures.

The Q exports finite indexed batches. This is not an ordinary unlimited BIP32
xpub. Replenishment requires another Q export. The Q must compare wallet
identity and verify receiving information on its own screen. Public metadata
from a host is untrusted even when syntactically valid.

Record allocated/exported coordinate ranges durably before publishing batches.
Re-exporting an existing batch is labelled identical re-export, not fresh
replenishment. The web app merges by wallet identity and full coordinate,
rejects conflicting public entries, and records receive/change allocation
before display or PSBT preparation. Cancellation does not return allocated
addresses to the fresh pool.

The existing web app gains an explicit Q watch-only mode with multiple named
public wallets, receive/change pool counts and replenishment, funding data,
balances, UTXOs, transaction history, and prepared/awaiting-signature/authorized/
broadcast/confirmed/conflicted states. Use a configurable local Bitcoin Core
backend for both networks; RPC credentials stay in that local backend. External
providers require explicit configuration and privacy disclosure. Missing
history, incomplete sync and reorganizations produce uncertain status rather
than falsely verified balances.

Watch-only browser/backend/subprocess/persistence paths must never create or
import wallet secrets or call existing secret-generating/signing flows. Legacy
funding uses actual PSBTs with Coldcard-controlled or externally signed inputs,
never a host deposit key. Track bare-script vaults by scripts/outpoints and
retain nonstandard miner-submission requirements.

Public backup restoration recovers public records, not proof that remaining
addresses were never allocated. Quarantine a restored old pool from fresh
allocation until reconciled with authoritative allocation history. If individual
allocations cannot be recovered, retire the whole old exported batch and request
a journaled disjoint batch. Without trusted allocation history, permit recovery
inspection/rescan but do not claim a fresh pool. Concurrent companion instances
must not independently allocate from the same batch without a shared allocator.
No web backup can reset device signing records.

## Real PSBT and required BBQr transport

Proposed initial spend shape: PSBT v0, one PQSB input, bounded ordered outputs,
SIGHASH_ALL, and no mixed or presigned input whose signature a search nonce
would invalidate. Legacy funding PSBTs use a separate ordinary-input flow and
do not consume PQSB disclosure authority. C0 must freeze supported shapes,
output counts, script sizes and total encoded/decoded limits.

Use standard transaction, UTXO/funding, script, output and final-unlocking PSBT
fields. Require full funding bytes for the Q's outpoint/value/script validation;
a host-supplied witness UTXO alone is insufficient for the specified workflow.
Use documented namespaced/versioned proprietary keys for wallet/vault identity,
derivation coordinates, profile, request binding and signing state. C0 assigns
the exact namespace/subtypes and global/input/output scope. Output-scope change
metadata is a claim until independently checked against Q-derived data.

Reject absent required data, duplicate keys, conflicting metadata, unknown
protocol versions, invalid profiles and unsupported shapes. Test standard and
proprietary field parsing, preservation and serialization at all three scopes;
do not assume existing unknown-field handling suffices. Reject unsupported
signing-affecting extensions explicitly. JSON is not a PSBT.

Canonical approval binds the full original unsigned transaction, funding
commitment/outpoint/value/script, wallet/profile/coordinate/network identity,
all ordered output scripts/amounts, exact fee and the permitted bounded sequence/
locktime search domain. Search may change only those nonce fields. Independently
reconstruct owned input/change scripts and verify funding, recipients and fees.
A host claim of change or solver success is not authorization. Display network,
construction, classical level/meaning, funding, every recipient, fees, change and
one-time consequences on Q. Use fresh separately allocated PQSB change vaults
when applicable, and prevent unsupported funding/address reuse.

Freeze and revalidate the final transaction before signing/finalization. Return
a valid updated/finalized PSBT; final scriptWitness/scriptSig belongs in its
standard final field, never in an ECDSA partial-signature field. The web app
reconciles every result against the original request and permitted nonce domain
before finalization or broadcast. Raw finalized transactions need the same check.

Required flow: web app displays actual unsigned PSBT bytes as BBQr type P; Q
scans, reviews, approves and signs; Q displays the signed result; browser camera
imports signed PSBT type P or finalized transaction type T. Use BBQr even for one
frame. Public-wallet exports use the appropriate type fixed by C0. Pin the
Coinkite BBQr reference and reuse compatible maintained implementations.

Both ends require multipart animation, progress, adjustable speed/density,
pause/resume, cancellation and useful errors. Bound frame collection and
decompression; handle repeated/out-of-order frames, incomplete scans, malformed
frames, mismatched sessions/types and oversized data. Reassembly is not
authentication: independently validate the PSBT or transaction. `.psbt`
upload/download and microSD remain fallback paths. File transfer alone does not
satisfy the required BBQr workflow.

## Secret boundary and disclosure lifecycle

The computer, local backend/browser, files and scanned requests are untrusted.
All secret-dependent search stays on Q. Reference SegWit jobs include the scalar
pool (`qsb2/solver.py:81–93`); Legacy jobs include scalar tables, and prefilters
can reveal secret-derived information. No such jobs, filters, secret-bearing
checkpoints or candidate disclosures cross the boundary. Only coarse search
status/progress is public before durable completion.

The durable device journal is separate from deterministic derivation and web
chain status. A second distinct signature can weaken a vault even when the first
was never broadcast. Browser restart, cancellation, lost BBQr responses, mempool
eviction, an unspent output or a reorganization never resets authorization.

| Durable state | Permitted action |
| --- | --- |
| Authoritatively allocated, undisclosed | Independently approve one request and commit its reservation |
| Reserved | Search/resume that exact request; cancellation retains reservation |
| Complete | Re-export exact committed transaction/PSBT bytes |
| Missing, restored without trusted history, ambiguous or corrupt | Recover deterministic keys/public data; no distinct signing authorization |

Commit and verify the reservation before any spend-enabling material is
released. Bounded cancellable search checkpoints remain device-local and
request-bound. A candidate is insufficient: reconstruct/recheck digests, exact
DER lengths, commitments, distinct indices, pins, arrangement bounds,
cosignatures and final assembly. Commit the exact final result before QR,
microSD, USB-download buffers or logs expose it. Fee replacement is distinct
and refused. Lost responses permit identical re-export, not a new search result.

Serialize operations and storage writers. After asynchronous boundaries and
before commit/export, recheck context/network, request identity, imported-buffer
integrity and journal state. Context changes clear secrets. Allocate sufficient
persistent result space before issuing a vault for funding. Bind one funding
outpoint per vault; additional funds never authorize another disclosure.

## Restoration, fresh allocation and multiple devices

**A seed alone cannot prove that another device has not already disclosed the
same deterministic secrets.** A rescan cannot find withheld signatures; an old
valid MAC cannot prove a backup current. This architecture grants no recovery
override based on a user assertion, an UNUSED flag or an apparently unspent
output. Multiple contexts resolving to identical keys share one disclosure
history regardless of how they were activated.

With an intact authoritative journal, the active BIP39 wallet can allocate
monotonic account/receive/change ranges, sign within that ledger and re-export
completed results. Record ranges before export and never recycle them. Existing
same-device trusted history remains authoritative when ordinary settings or
wallet backups are restored; reject crafted imported PQSB state fields.

With lost/untrusted history, derivation can still recover every secret,
commitment, script and address. Allow recovery-labelled public export and rescan,
but do not silently authorize signing or fresh allocation from apparently new
indexes/accounts. The source of trustworthy allocation/disclosure history must
be explicit. Cross-device copying of an authenticated ledger is insufficient:
both copies could authorize a different first spend. A safe transfer needs a
separately reviewed exclusive handoff or another trusted coordination mechanism.
An identical stored result can be re-exported when its original trusted record
is available; this is not permission to derive and create a new result.

**Authority establishment remains provisional.** Under an honest owner using
one signing device and preserving its journal, a sole-authority policy is a
feasible operational model. It is not a guarantee against independently operated
seed clones or stale/restored ledgers. Observing creation of a fresh mnemonic
could supply an initial-history assumption, but no existing hardware provenance
marker was established here, and observation cannot prevent later cloning.
A fresh-seed-only product restriction has not been accepted and would fail to
cover existing active-wallet/recovery use cases. Do not implement or advertise
that restriction as satisfying the amendment.

The unresolved work is a reviewed authority-enrollment/transfer policy covering
the active wallet without inventing proof of no prior use. Until resolved,
fail closed whenever trusted history is absent. Deterministic key recovery is
required and feasible; **safe seed-only spending recovery after journal loss is
not established**. Preserve this coverage gap explicitly rather than weakening
one-time guarantees. Ordinary Bitcoin wallet recovery is unchanged. Explain
journal-loss, multiple-device and firmware-replacement limits before funding.

## Candidate journal storage and upgrades

A Q-only raw append-only region before the existing filesystem is a candidate,
not a validated backend. Options are 64 KiB at `0x08170000..0x08180000` or
128 KiB at `0x08160000..0x08180000`; the filesystem remains unmoved. Signed-image
bounds become `0x150000`/`0x140000` bytes from `0x08020000`. The baseline
`0x120000` padded image leaves 192/128 KiB growth respectively; final engine fit
is unproven. Use a Q-only linker change because its current layout is shared.

Journal protection may use separate versioned hash domains rooted in the active
BIP39 seed, with precisely specified authenticated-encryption/nonce behavior.
It must not introduce an extra secret needed for key recovery. Authentication
protects integrity, not freshness: restoring an old valid journal is still
unsafe. Clear key material; retain historical derivation versions independently
of journal-schema migrations.

Exclude journal bytes from load sections and firmware padding. Check map/ELF,
signed header length and DFU ranges. Use immutable aligned records, explicit
commit markers, fixed-range native writes, hardware-error propagation and
physical-completion verification. Uncertain records quarantine authority rather
than reverting to UNUSED. Do not erase/compact live history or automatically
format unknown state. Capacity exhaustion refuses new allocation.

Compatible upgrades must preserve journal and historical derivation versions.
Existing signature, high-water and world-checksum behavior remains intact,
including development/red-light warnings. Do not auto-bless flash or advance OTP.
Application checks can reject overlapping upgrades but unrelated firmware may
ignore the reservation. Device identity is not an anti-rollback primitive.
Trusted firmware and exclusion of raw internal-flash snapshot rollback are
explicit assumptions, not protection supplied by the public wallet identifier.

Native durability, interrupted programming, ECC/read faults before application
startup, erase boundaries, cache behavior and ordinary-wallet availability remain
validation gates. Simulator results do not establish physical persistence.
Do not publish unrelated suspected upstream vulnerabilities in this design;
follow repository security policy.

## Enablement and interoperability gates

1. Independently review C0's exact derivation, sampling and format rules; publish
   cross-implementation vectors for all profiles/networks and historical versions.
   Resolve implementation provenance separately from invoking the reference.
2. Complete both Q engines and independent transaction authorization. A bounded
   predicate prototype is not a signer or complete Legacy engine. Measure Q
   size/RAM, throughput, responsiveness and resume/cancellation; separate host
   estimates from actual physical evidence.
3. Resolve authority enrollment/transfer and test durable allocation/reservation/
   result state, missing histories, stale backups, restored/imported seeds,
   context aliases, full storage and multiple devices. Retain unsatisfied
   recovery capabilities explicitly; do not grant an unsafe override.
4. Implement the watch-only app's persistent finite pools, allocation, Core-backed
   tracking/rescan/reorg handling, secret isolation, genuine PSBT construction,
   scoped proprietary fields and signed-result reconciliation.
5. Exercise real BBQr P/T payloads, browser-camera and Q encoder/decoder paths,
   realistic multipart sizes, bounded malformed input, interruptions and replay.
   Distinguish rendered-frame, simulator and physical scanner tests; report
   unavailable hardware verification explicitly.
6. Demonstrate complete regtest flows from known test mnemonic/passphrase through
   Q export, web import, funding discovery, PSBT/BBQr review/signing, returned
   reconciliation, consensus validation and mining. Verify normal SegWit mempool
   policy, isolated Legacy submission settings, adversarial cases and ordinary
   wallet regressions, including irreversible disclosure state after reorganizations.
7. Implement/verify mainnet offline, build the development-signed Q artifact,
   record both forks' reviewed PRs and compatible commits, shared specs/vectors,
   web launch/build/test commands and remaining limitations. No real funding,
   mainnet broadcast, physical flashing or release publication occurs without
   separate instruction.

Every substantial PR in either fork follows the requested `gh-process-pr`
workflow. A feature is complete only when both repositories interoperate.
