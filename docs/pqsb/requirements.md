Fork https://github.com/coldcard/firmware into orangepillz, clone the fork locally with its recursive submodules, and implement EspressoSystems PQSB for the COLDCARD Q on both Bitcoin regtest and mainnet. Use https://github.com/EspressoSystems/PQSB as the protocol reference. Deliver working firmware, necessary companion tooling, automated tests, documentation, and a buildable Q firmware artifact through the substantial PR sequence below.

REPOSITORY SETUP

Create orangepillz/firmware if it does not exist. If it already exists, verify its relationship to upstream and preserve existing work. Use origin for the fork and upstream for Coldcard/firmware. Clone into a suitable local workspace without spaces in its path, or safely reuse an existing checkout.

Inspect repository instructions, security advisories, build requirements, licensing, and existing tests before implementation. Select and record an appropriate patched Coldcard base commit. Pin the PQSB reference commit and dependencies so changes remain reproducible.

Study PQSB’s current pqai-btc-everything/implementation-app/ implementation, paper, security documentation, and tests. Distinguish it from older implementation snapshots.

SCOPE

Implement the current SegWit PQSB P2WSH-with-pins construction as the default workflow. Also implement Legacy PQSB as a separate advanced workflow with its actual nonstandard funding and miner-submission requirements.

Both workflows must support regtest and mainnet. Mainnet support must include the actual network handling, lock creation, funding validation, transaction approval, signing, and final transaction export.

Integrate with the existing COLDCARD Q architecture and chain selection. Preserve ordinary Bitcoin wallet functionality and existing security protections.

Do not modify Bitcoin consensus rules, substitute a different signature scheme, silently reduce security parameters, or present a simulated signer as device implementation.

PR AND REVIEW WORKFLOW

Work through the seven PRs below. Each should deliver a coherent, substantial increment with its relevant tests and documentation. Adjust boundaries when the code warrants it, while preserving explicit dependencies and independently reviewable changes.

Maintain docs/pqsb/plan.md with the architecture decisions, PR sequence, dependencies, acceptance criteria, PR links, review outcomes, and remaining blockers. Update it throughout execution.

For every PR:
1. Implement on a dedicated branch based on the latest merged prerequisite.
2. Run the relevant checks and inspect the complete diff.
3. Push to orangepillz/firmware and open a PR against the fork.
4. Invoke and follow the installed $gh-process-pr skill.
5. Resolve actionable findings, add regression coverage where warranted, and repeat review and required checks after revisions.
6. Merge only after the skill’s review process and applicable checks are satisfied.
7. Update the local base and continue to the next PR.

Locate and read $gh-process-pr before using it. Do not replace it with a generic self-review or claim to have run it if unavailable. If the skill or a required dependency is missing, report the specific blocker, preserve the PR unmerged, and continue other unblocked work.

You are authorized to create branches, push commits, open PRs, and merge passing PRs within orangepillz/firmware. Do not open upstream PRs, force-push shared branches, or overwrite unrelated work.

Use separate implementation and review agents where available, particularly for cryptography, secret handling, and transaction authorization. Keep parallel work isolated until its prerequisites are settled.

PR 1: REPRODUCIBLE FOUNDATION AND REFERENCE HARNESS

Establish the Q build and simulator baseline, dependency setup, and focused CI/check commands. Record pre-existing failures separately.

Add a pinned PQSB reference harness with deterministic, clearly nonproduction fixtures. Establish differential checks for lock scripts, commitments, transaction serialization, sighashes, and known valid/invalid spends.

Document the supported constructions, parameter sets, network behavior, implementation boundaries, and acceptance criteria. Inspect existing Q integration points, including shared/manifest_q1.py, stm32/Q1-Makefile, and the simulator/test infrastructure.

Acceptance: an unchanged Q baseline builds or has a precisely reproduced environment blocker, the reference harness runs, and the implementation plan identifies concrete integration points.

PR 2: SECURITY ARCHITECTURE AND SEARCH FEASIBILITY

Resolve the device/computer division before implementing the production signing workflow.

Audit upstream search inputs and outputs. The existing SegWit solver jobs include the secret scalar pool. Do not export those jobs, scalar tables, secret-bearing prefixes, or other equivalent material while describing the computer as untrusted.

Keep secret-dependent search on the Q unless a separately reviewed design demonstrates that delegated computation preserves the intended security against a malicious computer. Keeping only an ordinary ECDSA cosigner key on the Q is insufficient justification for exposing the PQSB secret pool.

Implement a native feasibility prototype where needed. Measure search throughput, memory use, firmware size, responsiveness, cancellation, and resumability. Separate actual Q measurements from simulator results and estimates.

Specify the exchange protocol, transaction binding, trusted state, secret derivation, one-time disclosure rules, and recovery assumptions. Define exactly what crosses each boundary and why it is safe.

Acceptance: a reviewed architecture and executable prototype establish the implementation path and realistic performance. If a material cryptographic or hardware limitation remains, record the evidence and continue unblocked work without weakening the security model.

PR 3: DEVICE SECRET MANAGEMENT AND ONE-TIME VAULT STATE

Implement device-owned vault creation and secret handling using appropriate existing COLDCARD facilities.

Use independent device entropy or a reviewed hash-based derivation rooted in appropriate secret seed material. Separate protocol versions, networks, vault identities, active passphrases, and temporary wallets. Do not derive PQSB secrets solely from an elliptic-curve private key whose corresponding public key could expose that derivation input through a future discrete-log attack.

Preserve upstream requirements for fresh secrets, valid scalar distributions, commitments, and per-vault cosigner keys. Keep production secret pools out of host files, debug output, logs, and fixtures.

Implement a durable lifecycle that commits the exact authorized signing result or disclosure reservation before releasing any spend-enabling material. Permit safe re-export of the same result. Reject a second distinct spend, including ordinary fee replacement, that would disclose additional material.

Address interrupted writes, cancellation, power loss, stale imports, concurrent requests, backup restoration, seed restoration, and use across multiple devices. Do not treat encrypted settings or a restored “unused” flag as proof that secrets were never disclosed.

Define safe recovery behavior and remaining hardware assumptions honestly. Fail closed when restored state cannot establish safe signing.

Acceptance: meaningful state-transition and fault-injection tests demonstrate the supported one-time and recovery guarantees.

PR 4: Q CRYPTOGRAPHIC ENGINE AND TRANSACTION AUTHORIZATION

Implement the device-compatible cryptographic and transaction machinery for SegWit and Legacy PQSB, using native code where Q performance requires it.

Reproduce the pinned upstream constructions and approved parameter sets. Cover script construction, transaction digests, OP_CODESEPARATOR behavior, exact short-signature lengths, commitment openings, indexes, pins, arrangement bounds, ordinary cosignatures, and final witness/scriptSig assembly.

The Q must independently validate the funding transaction and selected outpoint, amount, expected lock script, transaction outputs, fees, parameters, and network context. It must reconstruct the data it authorizes and recheck it before releasing the result.

Treat imported transaction fields, solver reports, claimed fees, and claimed change as untrusted. A solver “hit” is not sufficient validation.

Use existing secret cleanup practices and bounded parsing. Reject unsupported forms explicitly. Do not weaken existing PSBT or transaction validation globally to accommodate PQSB.

Acceptance: differential vectors match the pinned reference, malformed and mutated spends fail, and the implementation fits the real Q firmware target.

PR 5: COMPLETE Q USER FLOW AND COMPANION TOOLING

Implement the usable workflow: create a vault, inspect/export funding information, import funding and a spend request, review the payment, perform the approved search/signing process, and export the final transaction.

Use microSD as the required air-gapped transport. Add QR/BBQr support where the existing transport and payload limits permit, with explicit tests for any claimed support.

Define a bounded, versioned exchange format. Use PSBT extensions only if they represent the complete workflow safely; otherwise document and implement a dedicated format. Do not imply that an ordinary PSBT signature insertion implements PQSB.

Provide companion tooling for public-data coordination, transaction preparation, reference verification, and final transaction export. Any delegated computation must follow PR 2’s reviewed boundary.

Display the network, construction, security parameter meaning, funding amount, recipients, fees, change, and one-time-use implications on the Q. Support progress, cancellation, and safe resumption for long searches.

Use fresh PQSB vaults for change when applicable. Clearly prevent unsupported funding/address reuse. Keep Legacy’s nonstandard submission workflow distinct.

Acceptance: a user can complete the full workflow through the Q simulator and companion tool without manually editing internal files or exposing the secret pool.

PR 6: REGTEST INTEGRATION, ADVERSARIAL TESTS, AND REGRESSIONS

Automate complete regtest workflows through the actual Q implementation: create vault, fund, import, review, search/sign, export, validate, submit, and mine.

Check transactions against both the upstream reference and Bitcoin Core consensus verification. Verify SegWit mempool acceptance with ordinary relay policy. Keep any permissive settings needed for Legacy tests confined to explicitly identified Legacy test environments.

Cover wrong networks, substituted funding, altered outputs, incorrect fees, malformed scripts, invalid indexes/pins, duplicate requests, unauthorized parameter changes, interrupted signing, stale backups, and additional disclosure attempts.

Include mainnet-intended parameter sets in verification. Clearly label reduced-work test parameters and prevent their accidental use on mainnet. Use bounded fixtures for routine CI and separate expensive search tests.

Run relevant existing wallet regressions. Test each claimed transport, noting that headless simulator success alone does not verify QR behavior.

Acceptance: reproducible end-to-end tests exercise the firmware implementation, adversarial cases are rejected, and ordinary wallet functions retain their expected behavior.

PR 7: MAINNET WORKFLOW, Q BUILD ARTIFACTS, AND RELEASE DOCUMENTATION

Complete and enable the implemented mainnet workflows once preceding requirements are satisfied. Integrate with existing mainnet/regtest identities and enforce consistent network handling in addresses, vault records, derivation, imports, and UI.

Rebuild and validate upstream recorded mainnet transactions from public fixtures. Verify mainnet encoding and signing behavior offline. Distinguish consensus validity, relay policy, and actual network broadcast.

Build the actual COLDCARD Q firmware artifact using its supported development-signing process. Record source commits, toolchain versions, build commands, artifact hashes, firmware size, memory measurements, and search performance.

Document installation, vault backup/recovery, parameter selection, operational limitations, and both network workflows. Preserve development-firmware warnings and bootloader behavior. Do not claim vendor signing or an independent security audit.

Describe upstream security levels accurately as classical forgery-work estimates where applicable. Explain the remaining quantum-search and one-time-state assumptions without inventing security guarantees.

Acceptance: the fork contains the completed implementation, reviewed PR history, passing applicable checks, a Q-compatible build artifact, and instructions sufficient to reproduce and use the supported workflows.

EXECUTION LIMITS AND COMPLETION

Do not fund wallets, move real funds, broadcast mainnet transactions, flash physical hardware, or publish a release automatically. Mainnet implementation and offline verification are required; those external actions need a separate instruction.

Continue through the PR sequence without asking for routine implementation decisions. Resolve ordinary engineering choices from repository conventions and the reviewed architecture.

Do not stop at a design document, reference wrapper, simulator-only demonstration, or regtest-only feature. If a concrete blocker prevents full delivery, finish all unblocked work and report the exact unmet requirement with evidence.

At completion, provide:
- Fork URL and local checkout path.
- PR links, merge commits, and $gh-process-pr review outcomes.
- Implemented construction/network/parameter support matrix.
- Build artifacts and hashes.
- Reproducible build, test, and usage commands.
- Test results and measured performance, separating simulator and physical-device evidence.
- Remaining limitations and any blockers to the original goal.