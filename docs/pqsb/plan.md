# PQSB for COLDCARD Q: execution record

Status: firmware F1–F5 and companion C0–C2 are merged. Enumerable v2 replacement-device discovery
has passed its isolated regtest acceptance; companion R-C and firmware R-Q are merged.
F6 acceptance is merged; the F7 Q development artifact is built and independently
qualified. [PR 8](https://github.com/orangepillz/firmware/pull/8) records final delivery review. Original requirements are preserved
in [requirements.md](requirements.md). The [deterministic wallet / watch-only /
PSBT / BBQr amendment](amendment-deterministic-watch-only.md) supersedes conflicting
original options: BIP39 deterministic recovery, genuine PSBT and two-way BBQr are
required; microSD remains a fallback. No extra secret salt or device-only vault
entropy is permitted.

The later [seed-only discovery amendment](amendment-seed-only-discovery.md) is
also required. Existing v1 UID/epoch account namespaces require public metadata
and do **not** satisfy replacement-device discovery. Preserve that version for
compatibility; add an independently reviewed enumerable version and a public-only
Q/companion discovery loop before F6/F7 completion. Discovery must not restore
missing one-time signing authority. The seed-only discovery gate has passed; this does not establish safe spend
recovery without trusted signing history.

## Sources and base

- Fork: https://github.com/orangepillz/firmware (upstream Coldcard/firmware).
- Selected Coldcard master base: `fab5f64a8346e9a1d71d0792e49bb0f1ca9422a8`.
  Q version string is 1.5.3Q. This base includes RNG fix
  `ca72463709f4e3f8964952039d5caf955f566a87`, seed-error handling
  `82ced47a8cfec13af5c497554526e20e2eab19b3`, hardware-path self-test
  `7ac5d98acf5afe14b1cd53a4dc534e179521dcf2`, and boot failure handling
  `b902f91d0e231c3648d09daf0d3d5c28b57754cf`.
  Preserve the upstream entropy advisory and RNG build checks.
- Companion fork: https://github.com/orangepillz/PQSB; extend the existing
  `pqai-btc-everything/implementation-app/tools/pqsb_app.py` and supporting modules.
  Keep `../pqsb-reference` pristine for differential checks; use `../pqsb` for edits.
- Reference and selected companion upstream base: https://github.com/EspressoSystems/PQSB at
  `944bc932151ea61bfd4774b6855a36a2b96b62bb`.
  Use `pqai-btc-everything/implementation-app`, including its pins construction,
  security document, paper source, tests, and public transaction fixtures.
  `implementation-main`, `implementation-cuda`, and `implementation-metal` are
  historical snapshots, not the implementation target.
- Firmware retains `COPYING-CC` (MIT with Commons Clause) and dependency notices.
  No license grant was found in the pinned PQSB tracked tree. Invoke the separately
  obtained reference for tests; do not vendor its source into firmware. A source
  port requires license resolution; independently authored code requires its own
  provenance and protocol review.

## PR sequence and gates

Firmware rows depend on preceding firmware prerequisites; companion dependencies
are explicit below. Every PR in either fork uses dedicated branches,
complete diff inspection, applicable tests, and the installed `gh-process-pr`
workflow: isolated review worktree, independent read-only reviewer, fixes and
re-review to CLEAN, current-base validation, SHA-guarded push and rebase merge.
No upstream PRs, mainnet broadcasts, physical flashing, or releases are authorized.

| PR | Increment | Acceptance gate | Link / review / merge |
| --- | --- | --- | --- |
| 1 | Reproducible foundation and reference harness | Unchanged Q baseline built or precise environment blocker; pinned deterministic harness; integration map | [PR 1](https://github.com/orangepillz/firmware/pull/1) merged `6c8b1e21`; CLEAN review of `4720a0ed`, local and hosted tests passed |
| 2 | Security architecture and bounded native search feasibility | Reviewed secret boundary; executable prototype; measured memory, size, cancellation and throughput, clearly distinguishing host and Q | [PR 2](https://github.com/orangepillz/firmware/pull/2) merged `5063e334`; CLEAN review of `9f37b205`; native/reference tests and Q/simulator builds passed |
| 3 | Deterministic BIP39 derivation, finite public export and durable signing state | Cross-implementation vectors; context separation; exact result commit; fail-closed recovery | [PR 3](https://github.com/orangepillz/firmware/pull/3) merged `25551681`; CLEAN review of `8d8da1d6`; 43 host tests, native vectors/model, Q build, three-chain simulator and hosted checks passed; see [authority.md](authority.md) |
| 4 | Crypto engine, PQSB PSBT parsing and independent authorization | Both constructions; real PSBT field preservation/finalization; reject fake change and invalid search edits; Q target fit | [PR 4](https://github.com/orangepillz/firmware/pull/4) merged `f48fdd15`; CLEAN review of `4feb059b`; both native signing lifecycles at 512 KiB, all 26 crypto vectors, Q build and hosted checks passed |
| 5 | Q flow and required BBQr send/receive | Actual P PSBT scans and signed P/T export; bounded multipart handling, microSD and progress/resume | [PR 5](https://github.com/orangepillz/firmware/pull/5) rebase-merged `b91f5005`; CLEAN review `8ef5e3ac`; both full frozen 512 KiB GUI workflows, offline mainnet SegWit, 86 focused tests, 10 crypto tests, Q build and hosted jobs passed |
| 6 | Joint regtest, adversarial and wallet regressions | Deterministic recovery -> public import -> funding discovery -> PSBT -> actual BBQr -> Q signing -> reconciliation -> Core acceptance/mining; irreversible state | [PR 7](https://github.com/orangepillz/firmware/pull/7) rebase-merged `9245f21c`; final CLEAN `897b0cc7`; bounded subprocess cleanup and v1-mode findings fixed; both current-build regtest flows, recovery, ordinary wallet and upstream regression evidence retained in `testing/pqsb/evidence/` |
| 7 | Mainnet offline verification and Q artifact | Complete network handling, development-signed Q artifact with provenance/hash, usage and recovery docs | [PR 8](https://github.com/orangepillz/firmware/pull/8); offline mainnet acceptance passed; key-0 Q1 artifact built at reviewed `3ac9d546`, signature/DFU/unsigned-part checks passed; see [delivery record](delivery-record.md) |

### Companion sequence and authoritative protocol

| PR | Repository / ownership | Acceptance and dependencies | Status |
| --- | --- | --- | --- |
| C0 | PQSB: authoritative versioned protocol and interoperability vectors | Exact seed-rooted sampling/shuffle/rejection; public finite-batch format; PSBTv0 PQSB proprietary keys at global/input/output scope; request/search binding; BBQr limits | [PQSB PR 1](https://github.com/orangepillz/PQSB/pull/1) merged `e68db54b`; CLEAN after fixing seed/passphrase wallet identity collision |
| C1 | PQSB: public wallet import, persistence, allocation, chain tracking | Multiple named watch-only wallets, finite receive/change pools, backup/merge/rescan, local Core RPC kept server-side, pending/confirmed/conflicted/reorg semantics; no secret flow invocation | [PQSB PR 2](https://github.com/orangepillz/PQSB/pull/2) merged `70e8f111`; CLEAN after rendered-wallet switch and exact backup-byte fixes; 55 tests, Core regtest tracking and Chrome passed |
| C2 | PQSB: PSBT builder, BBQr animation/camera and result reconciliation | Genuine PSBT bytes as type P, returned P/T, supported-input and change checks, Legacy funding PSBT, bounded codec and real rendered-frame tests | [PQSB PR 3](https://github.com/orangepillz/PQSB/pull/3) merged `02963c1c`; CLEAN at `5d356f65` after fixing known-funded Legacy target reuse; 97 tests, 13 consensus tests, Chrome QR/camera and Core tracking pass |
| R-C | PQSB: enumerable derivation, discovery coverage and companion workflow | Preserve v1; vectors; public scan/expansion; no secret import; discovery-only authority | [PQSB PR 4](https://github.com/orangepillz/PQSB/pull/4) rebase-merged `231da9b2`; CLEAN at `6a5c48c7`; transport/freshness/display findings fixed; 134 tests, Core bulk benchmark, Chrome and hosted checks passed |
| R-Q | Firmware: v2 derivation and replacement-Q discovery | Different UID/fresh journal reproduces identities/scripts from seed/passphrase only; no signing authority from rescan | [PR 6](https://github.com/orangepillz/firmware/pull/6) rebase-merged `8ef1ee39`; final CLEAN review `0135abae`; [recovery policy and acceptance evidence](recovery-v2.md); full replacement recovery, native 52-vector, context/authority/PSBT/UI tests and Q build pass. Independent CLEAN at `8c878e48`; full current-build SegWit/Legacy regtest and offline mainnet flows pass; 29 upstream BIP39 regressions and Q build/RNG checks pass |

The authoritative specification lives in the PQSB fork under
`pqai-btc-everything/implementation-app/docs/coldcard-protocol/`; firmware pins C0 `e68db54b65a94b11eb94c6bc03d437000079ed3e` and fixture hashes in `test_derivation.py`. No independent competing format definitions.
Record compatible commit pairs and dependent PR URLs before calling integration
complete. Historical C2 signing-fixture pair: firmware
`f48fdd157b114b246ea09674416ac5a201651f76` / companion
`02963c1c340d5dc36bf4165f127024f10e9fa4e2`. C2 recreates both native F4
requests byte-for-byte and independently verifies their returned P/T results.
Its Chrome tests use actual rendered QR and fake-video camera capture; Core
payment observations there are synthetic. Full Q UX and live-chain spending subsequently passed the distinct F5/F6 gates;
the final source/binary pairs are in [delivery-record.md](delivery-record.md).

## Concrete integration points

- `shared/manifest_q1.py`: Q-only modules. Keep normal wallet paths unchanged.
- `stm32/Q1-Makefile`, `stm32/shared.mk`: Q build, development signing,
  `rng-code-check`; preserve bootloader and production-key distinctions.
- `stm32/COLDCARD_Q1/layout.ld`: actual target memory limits; inspect map files.
- `external/c-modules`: bounded native search engine registration.
- `shared/chains.py`: `BTC` / `BitcoinMain`, `XRT` / `BitcoinRegtest`, `bc` / `bcrt`.
  Bind network to vault and request even though transactions alone do not identify it.
- `shared/seed.py:generate_seed`, `shared/stash.py`, `shared/pincodes.py`:
  active BIP39 binary-seed access, context and cleanup. Never root PQSB secrets only in a
  potentially exposed elliptic-curve private scalar.
- `shared/nvstore.py`, `shared/sflash.py`, `shared/backups.py`: persistence and
  recovery audit. Encrypted settings and an unused flag do not prove non-disclosure.
- `shared/flow.py`, `shared/actions.py`, `shared/ux_q1.py`, `shared/files.py`:
  entry points, independent approval and microSD PSBT fallback.
- `shared/bbqr.py`, `shared/scanner.py`: required PSBT BBQr input and signed-result
  output, including real encoding/decoding and bounded multipart/decompression tests.
- `unix/variant`, `unix/simulator.py --q1`, `testing`: simulator and regression
  infrastructure. Simulator success does not establish physical timing or QR behavior.

## Security architecture constraints

The host coordinates public funding and payment data only. All secret-dependent
search stays on Q until a separate reviewed design proves another boundary safe.
Upstream `qsb2/solver.py` exports scalars and signed scalar tables; Legacy solver
jobs and scalar-derived prefilters are also secret. An ordinary ECDSA cosigner
does not justify exposing these materials.

Derive vault secrets solely from the active BIP39 binary seed and documented
public coordinates with versioned hash domains; preserve historical derivations.
Public exports contain finite indexed receive/change pools, never seed/xprv/root,
openings, secret tables, pin tags or solver jobs. The companion is watch-only.

Before any spend-enabling output, commit an immutable authorized request and the
exact result or disclosure reservation. Only identical result re-export is safe;
fee replacement is a distinct disclosure. Generic settings are insufficient:
`nvstore.py` documents that its block device does not implement useful `os.sync()`.
Power loss, stale backup, seed restoration, temporary wallets, passphrases and
multiple devices require explicit state semantics and fault tests before signing.

Independently validate funding bytes/outpoint/value/script, recipients, fees,
change, network context and parameters on Q. Recompute digests and verify search
results, exact DER lengths, pins, indexes and arrangement cutoff. Preserve normal
PSBT checks. Genuine PSBTv0 is required: standard UTXO/transaction/finalization fields
plus versioned namespaced proprietary metadata at every necessary scope. Do not
encode JSON as PSBT or put witnesses into ECDSA partial-signature fields.

## Implemented protocol support

| Construction | Networks | Reference parameter levels | Operational requirement |
| --- | --- | --- | --- |
| SegWit P2WSH with pins (default) | regtest, mainnet | 64, 72, 80, 87, 88, 95 | Fresh vault; intended mainnet default 80; no reduced-work test mode on mainnet |
| Legacy (advanced) | regtest, mainnet | 92, 100, 108, 116, 124, 132, 140 | Bare-script nonstandard funding and spend; direct miner submission |

Levels describe upstream classical forgery-work estimates, not guaranteed quantum
security. The reference's 91-bit public spend is a custom layout, absent from its
ordinary parameter table. Do not silently add it to supported selectable levels.
No performance promise follows from host GPU benchmarks. Default SegWit 80 has
about 2^31.79 expected trials; Legacy 124 has about 2^28.71, with different per-trial
work. Q throughput remains unmeasured.

## Evidence and remaining limits

See [security-architecture.md](security-architecture.md) for the amended boundary
and unresolved authority/recovery policy, and [feasibility.md](feasibility.md)
for executable native evidence. PR 2 was a research increment; it does not satisfy
the production signing gates merely by compiling.


- Reference verifier: `cargo build --release --locked` passed on the local host
  using pinned `verifier/Cargo.lock` (`bitcoinconsensus 0.106.0+26.0`).
- Reference `tests/run.py`: 0 failed, 0 skipped after solver build; pins suite: 0 failed.
  Focused harness: 9 passed with required consensus verification. See [baseline.md](baseline.md).
- Recursive firmware clone completed: all 197 submodule HEADs match gitlinks.
  Unchanged Q and simulator builds passed; see the baseline record.
- Docker CLI exists but daemon is stopped (`Cannot connect to the Docker daemon`).
  Native ARM GNU 15.3.Rel2 build and development signature verification passed.
- Native feasibility: 8 tests / 17,232 predicate comparisons passed; optional
  simulator bridge smoke passed; opt-in Q build and RNG checks passed. Default
  Q build excludes the probe. Full native searches subsequently passed F4–F7; physical Q performance remains unmeasured.
- Deterministic recovery cannot establish missing disclosure history. V2 original
  authority requires fresh device-generated seed provenance and authenticated local
  history; restored seeds remain discovery-only. The seed-only discovery amendment
  requires this distinction rather than permission to sign from an empty journal.
- Physical Q search speed and flash/SE durability remain unmeasured. Native engine,
  journal fault models and frozen Q workflows have passed their recorded gates;
  replacement-device acceptance passed at the exact pair recorded in recovery-v2.md.
  Live v2 Legacy signing also passed at `8c878e48`, including offline mainnet.
  Portable acceptance is merged and the final development artifact is qualified;
  independent review is repeated after each source change.

This record must be updated with each actual PR, reviewed head, validation result,
merge SHA, artifact and blocker. Unfinished gates must not be reported as complete.

## Portable integration acceptance

The F6 package provides executable real-Q-simulator/Core/browser flows in
[testing/pqsb/INTEGRATION.md](../../testing/pqsb/INTEGRATION.md), seed-only
replacement recovery in [RECOVERY.md](../../testing/pqsb/RECOVERY.md), and
[hashed source-specific evidence](../../testing/pqsb/evidence/README.md).
It uses the merged R-Q production code and companion `231da9b2`. Tests enforce
512 KiB for live signing, distinguish expected dependency patches from source
changes, and isolate permissive Legacy mining from standard SegWit policy.
Historical results retain their original commit/binary attribution; simulator
flash/SE and browser fake-camera results are not physical-device measurements.

## Offline mainnet and artifact qualification

Both constructions passed actual 512 KiB frozen-Q mainnet-format workflows using
synthetic funding and no broadcast. See [delivery-workflows.md](delivery-workflows.md)
for the exact tested source/binary pair and retained evidence. All production
firmware code is unchanged from the fully tested `8c878e48` tree; subsequent
increments contain tests, documentation and build-verification tooling.

The final artifact uses development key 0 and is vendor-unsigned. Follow
[artifact-reproduction.md](artifact-reproduction.md) and
[artifact-checklist.md](artifact-checklist.md). The external delivery manifest
records actual BIN/DFU/ELF hashes, source/dependency/tool provenance, inspected
signatures and independent verification against unsigned build parts. The
checked-in template intentionally does not impersonate a completed build.
No hardware flashing, real funding, mainnet broadcast or release publication is
authorized by these build instructions.
