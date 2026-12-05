# PQSB for COLDCARD Q: execution record

Status: foundation in progress. **No device PQSB signing or funding workflow is
implemented or enabled yet.** The reference harness is development tooling, not
a hardware-wallet implementation. Original acceptance requirements are preserved
in [requirements.md](requirements.md).

## Sources and base

- Fork: https://github.com/orangepillz/firmware (upstream Coldcard/firmware).
- Selected Coldcard master base: `fab5f64a8346e9a1d71d0792e49bb0f1ca9422a8`.
  Q version string is 1.5.3Q. This base includes RNG fix
  `ca72463709f4e3f8964952039d5caf955f566a87`, seed-error handling
  `82ced47a8cfec13af5c497554526e20e2eab19b3`, hardware-path self-test
  `7ac5d98acf5afe14b1cd53a4dc534e179521dcf2`, and boot failure handling
  `b902f91d0e231c3648d09daf0d3d5c28b57754cf`.
  Preserve the upstream entropy advisory and RNG build checks.
- Reference: https://github.com/EspressoSystems/PQSB at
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

Each row depends on the preceding merged prerequisite. PRs use dedicated branches,
complete diff inspection, applicable tests, and the installed `gh-process-pr`
workflow: isolated review worktree, independent read-only reviewer, fixes and
re-review to CLEAN, current-base validation, SHA-guarded push and rebase merge.
No upstream PRs, mainnet broadcasts, physical flashing, or releases are authorized.

| PR | Increment | Acceptance gate | Link / review / merge |
| --- | --- | --- | --- |
| 1 | Reproducible foundation and reference harness | Unchanged Q baseline built or precise environment blocker; pinned deterministic harness; integration map | [PR 1](https://github.com/orangepillz/firmware/pull/1); independent review in progress |
| 2 | Security architecture and bounded native search feasibility | Reviewed secret boundary; executable prototype; measured memory, size, cancellation and throughput, clearly distinguishing host and Q | Pending PR 1 |
| 3 | Device-owned secrets and durable one-time vault state | Fault-injection coverage; exact request reservation before disclosure; fail-closed restoration | Pending PR 2 |
| 4 | Crypto engine and independent transaction authorization | Both constructions; reference vectors; malformed-spend rejection; Q target fit | Pending PR 3 |
| 5 | Q flow and public-data companion tool | Full microSD flow in simulator; bounded formats; progress and safe resume | Pending PR 4 |
| 6 | Regtest, adversarial and wallet regressions | Actual device code exercised through funding, review, search, export, Core validation and mining | Pending PR 5 |
| 7 | Mainnet offline verification and Q artifact | Complete network handling, development-signed Q artifact with provenance/hash, usage and recovery docs | Pending PR 6 |

## Concrete integration points

- `shared/manifest_q1.py`: Q-only modules. Keep normal wallet paths unchanged.
- `stm32/Q1-Makefile`, `stm32/shared.mk`: Q build, development signing,
  `rng-code-check`; preserve bootloader and production-key distinctions.
- `stm32/COLDCARD_Q1/layout.ld`: actual target memory limits; inspect map files.
- `external/c-modules`: bounded native search engine registration.
- `shared/chains.py`: `BTC` / `BitcoinMain`, `XRT` / `BitcoinRegtest`, `bc` / `bcrt`.
  Bind network to vault and request even though transactions alone do not identify it.
- `shared/seed.py:generate_seed`, `shared/stash.py`, `shared/pincodes.py`:
  entropy, active secret context and cleanup. Never root PQSB secrets only in a
  potentially exposed elliptic-curve private scalar.
- `shared/nvstore.py`, `shared/sflash.py`, `shared/backups.py`: persistence and
  recovery audit. Encrypted settings and an unused flag do not prove non-disclosure.
- `shared/flow.py`, `shared/actions.py`, `shared/ux_q1.py`, `shared/files.py`:
  entry points, independent approval and required microSD transport.
- `shared/bbqr.py`, `shared/scanner.py`: optional transports, only after explicit
  payload-limit and real transport tests.
- `unix/variant`, `unix/simulator.py --q1`, `testing`: simulator and regression
  infrastructure. Simulator success does not establish physical timing or QR behavior.

## Security architecture constraints

The host coordinates public funding and payment data only. All secret-dependent
search stays on Q until a separate reviewed design proves another boundary safe.
Upstream `qsb2/solver.py` exports scalars and signed scalar tables; Legacy solver
jobs and scalar-derived prefilters are also secret. An ordinary ECDSA cosigner
does not justify exposing these materials.

Before any spend-enabling output, commit an immutable authorized request and the
exact result or disclosure reservation. Only identical result re-export is safe;
fee replacement is a distinct disclosure. Generic settings are insufficient:
`nvstore.py` documents that its block device does not implement useful `os.sync()`.
Power loss, stale backup, seed restoration, temporary wallets, passphrases and
multiple devices require explicit state semantics and fault tests before signing.

Independently validate funding bytes/outpoint/value/script, recipients, fees,
change, network context and parameters on Q. Recompute digests and verify search
results, exact DER lengths, pins, indexes and arrangement cutoff. Preserve normal
PSBT checks; use a separate exchange format if PSBT cannot represent the workflow.

## Intended support (not yet implemented)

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

## Evidence and open gates

- Reference verifier: `cargo build --release --locked` passed on the local host
  using pinned `verifier/Cargo.lock` (`bitcoinconsensus 0.106.0+26.0`).
- Reference `tests/run.py`: 0 failed, 0 skipped after solver build; pins suite: 0 failed.
  Focused harness: 9 passed with required consensus verification. See [baseline.md](baseline.md).
- Recursive firmware clone completed: all 197 submodule HEADs match gitlinks.
  Unchanged Q and simulator builds passed; see the baseline record.
- Docker CLI exists but daemon is stopped (`Cannot connect to the Docker daemon`).
  Native ARM GNU 15.3.Rel2 build and development signature verification passed.
- Q search speed, durable non-rollback state, implementation provenance, complete
  simulator workflows and final firmware artifact are unresolved acceptance gates.

This record must be updated with each actual PR, reviewed head, validation result,
merge SHA, artifact and blocker. Unfinished gates must not be reported as complete.
