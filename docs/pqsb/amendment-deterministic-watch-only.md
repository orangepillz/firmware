AMENDMENT: DETERMINISTIC PQSB WALLETS, WATCH-ONLY WEB APP, AND PSBT OVER BBQr

This amendment extends the original COLDCARD Q implementation goal and replaces the previous deterministic-recovery amendment. PSBT generation and BBQr transport are required deliverables. Retain the original regtest/mainnet scope, security requirements, substantial PR workflow, and $gh-process-pr review requirement.

1. FORK AND CLONE BOTH REPOSITORIES

Create or safely reuse these forks:
- orangepillz/firmware from https://github.com/coldcard/firmware
- orangepillz/PQSB from https://github.com/EspressoSystems/PQSB

Clone both locally, initializing recursive submodules where applicable. Preserve existing work. Configure origin to the corresponding orangepillz fork and upstream to its original repository. Record the selected upstream commits and dependencies.

Implement device functionality in the firmware fork. Extend the existing PQSB web application under pqai-btc-everything/implementation-app/, including tools/pqsb_app.py and its supporting modules, into the watch-only companion.

Maintain a coordinated implementation plan identifying repository ownership, protocol versions, matching commits, linked PRs, and integration dependencies.

You are authorized to create branches, push commits, open PRs, and merge passing PRs within both orangepillz forks under the original review requirements.

2. DETERMINISTIC SEED RECOVERY

Every PQSB vault’s long-term secret material must be deterministically recoverable from the active BIP39 seed phrase and passphrase plus documented public derivation coordinates. Do not require additional device-only entropy, random salts, or separately backed-up secret pools.

Specify a versioned, domain-separated hash-based derivation rooted in the BIP39 binary seed. Separate networks, constructions, parameter profiles, accounts, receive/change roles, vault indexes, and secret purposes.

Derive the scalar pools, cosigner keys, and Legacy auxiliary secrets deterministically while preserving upstream key-generation constraints. Specify exact encodings, sampling, shuffling, and rejection rules. Publish cross-implementation vectors proving identical recovery of secrets, commitments, scripts, and addresses.

Preserve historical derivation versions across firmware upgrades. Keep PQSB secret derivation independent of private material recoverable from exposed BIP32 public-key branches. Never derive PQSB secrets from an xpub.

3. PUBLIC WALLET EXPORT AND WATCH-ONLY IMPORT

Define one versioned public wallet format shared by both repositories. Include the wallet identifier, network, construction, parameter profile, derivation coordinates, and indexed public vault data needed to reconstruct funding scripts and addresses.

The Q must export finite batches of receive and change vaults. The web app must support importing, validating, merging, backing up, restoring, and replenishing these batches without reissuing previously allocated addresses.

Clearly document that this public export supplies a finite address pool. Do not present it as unlimited ordinary BIP32 xpub derivation.

Public wallet exports and unsigned requests must exclude seed material, xprvs, PQSB secret roots, openings, secret scalar tables, pin tags, and secret-bearing solver data. Finalized transactions may contain the selected openings and tags intentionally disclosed by the approved protocol.

Provide a way to compare wallet identity and verify receiving information on the Q.

4. WATCH-ONLY WALLET IN THE EXISTING WEB APP

Add an explicit COLDCARD Q watch-only wallet mode supporting both regtest and mainnet.

Implement:
- Multiple named wallets with persistent public wallet records.
- Receive screens that allocate fresh imported vaults and display their funding information.
- Confirmed and pending balances, UTXOs, transaction history, and funding/spend status.
- Receive/change pool counts and replenishment.
- Spend preparation with recipient, amount, fee, and supported input selection.
- Public-wallet backup, restoration, and rescanning.
- Clear prepared, awaiting-signature, authorized, broadcast, confirmed, and conflicted states.

Support a configurable local Bitcoin Core backend for both networks. Keep RPC credentials in the local backend. Make any external data provider an explicit configuration choice and describe its privacy implications. Handle incomplete synchronization, unavailable history, and reorganizations without presenting uncertain information as verified.

Watch-only mode must never create or import wallet secrets in the browser, backend, subprocesses, or persistence layer. It must not invoke the existing secret-generating or secret-bearing signing flows for imported hardware wallets.

For Legacy funding, construct a funding PSBT using Coldcard-controlled or externally signed inputs. Do not create a host-held deposit private key. Track bare-script vaults by their scripts and outpoints, and preserve their nonstandard submission requirements.

5. REAL PSBT GENERATION AND DEVICE SUPPORT

The web app must construct actual PSBT bytes for the Q to scan and sign. Specify the supported PSBT version and transaction shapes.

Use standard PSBT fields for transactions, UTXOs, scripts, outputs, and final unlocking data. Define documented, namespaced, versioned proprietary fields for PQSB-specific wallet/vault identification, derivation metadata, parameters, request binding, and signing state.

Implement corresponding parsing, validation, preservation, and serialization in the Q firmware. Test proprietary fields at global, input, and output scope, including change metadata. Do not assume existing unknown-field handling preserves every field.

Reject missing required fields, duplicates, conflicting metadata, unsupported versions, invalid profiles, and unsupported transaction shapes. Do not disguise JSON as a PSBT or place a complete PQSB witness into an ordinary ECDSA partial-signature field.

Specify how PQSB search may change locktime or sequence. Authorize only the necessary bounded changes, preserve approved outpoints, recipients, amounts, and fees, and freeze the final transaction before signing. Reject unsupported presigned inputs or combinations whose signatures would be invalidated.

The Q must independently reconstruct owned input/change scripts and validate funding data, recipient outputs, fees, and the complete PQSB construction. Host claims about ownership, change, or solver success are untrusted.

Return valid updated or finalized PSBTs. Put finalized unlocking data in the appropriate final scriptWitness or final scriptSig fields. The web app must reconcile the returned transaction with the original request and permitted search changes before finalization or broadcast.

6. REQUIRED BBQr WORKFLOW

Use https://github.com/coinkite/BBQr as the transport reference and reuse compatible maintained implementations.

The required user flow is:
1. Import the Q’s public wallet export into the web app.
2. Prepare a payment in the web app.
3. Display the actual PSBT bytes as BBQr, using file type P.
4. Scan that BBQr with the COLDCARD Q.
5. Review and approve on the Q.
6. Complete the approved PQSB signing process on the device.
7. Display the signed result on the Q as BBQr.
8. Scan it into the web app using the browser camera.
9. Validate the result and present the completed transaction.

Use BBQr even when the payload fits into one QR frame. Support multipart animation for larger payloads. Provide frame progress, adjustable display speed/density, pause/resume, cancellation, and useful error messages.

The web app must accept signed PSBT results as BBQr type P and finalized raw transactions as type T. Public wallet exports may use the appropriate documented BBQr type.

Implement bounded decoding and decompression. Handle repeated and out-of-order frames, incomplete scans, malformed frames, mismatched types, and oversized payloads. Validate the reassembled PSBT or transaction independently: BBQr transport is not authentication.

Keep .psbt download/upload and microSD as fallback paths. Successful file transfer alone does not satisfy the required BBQr workflow.

7. SECRET BOUNDARIES AND ONE-TIME STATE

Keep secret-dependent search on the Q unless the architecture review establishes a secure delegated-computation protocol. The watch-only app must not receive upstream secret-bearing solver jobs.

Maintain durable device signing records separately from deterministic key derivation and web-app chain status. Commit the authorized result or disclosure reservation before releasing spend-enabling data.

Cancellation, browser restart, a lost BBQr response, mempool eviction, or a reorganization must not make an exposed vault available for a different spend. Support re-export of the identical authorized result.

Specify recovery behavior for stale backups, multiple devices, and signed transactions that were never broadcast. Seed restoration or an unspent output must not automatically authorize another distinct signing session.

8. SUBSTANTIAL PRS AND REVIEW

Extend the original PR plan with separate substantial PRs in the PQSB fork for:
- Public wallet import, persistence, address allocation, and chain tracking.
- PSBT construction, BBQr display/camera import, and signed-result verification.

Coordinate these with firmware PRs for deterministic derivation, public export, PQSB PSBT handling, signing, and BBQr return.

Use one authoritative protocol specification and matching interoperability fixtures across both repositories. Link dependent PRs and record compatible commit pairs. Preserve working defaults after each merge.

Invoke $gh-process-pr for every PR in either repository. Resolve actionable findings and rerun the required checks and review before merging. Do not declare a feature complete until both repositories interoperate.

9. ACCEPTANCE TESTS AND DELIVERABLES

Demonstrate the complete regtest flow:
- Recover deterministic vaults from a known test mnemonic and passphrase.
- Export public data from the Q implementation and import it into the web app.
- Fund a vault and discover its balance.
- Build a genuine PSBT in the web app.
- Encode and scan the actual BBQr frames through the Q flow.
- Review/sign and return the result through BBQr.
- Decode, reconcile, finalize, and consensus-validate it.
- For standard SegWit spends, verify normal mempool acceptance and mine the transaction.
- Verify updated balances and irreversible one-time signing state.

Test both constructions, network separation, deterministic restoration, descriptor tampering, fake change, altered recipients/fees/prevouts, unsupported PSBT shapes, proprietary-field preservation, malformed BBQr, interrupted scans, replay, stale backups, and reorganizations.

Exercise realistic payload sizes and the actual QR encoder/decoder paths. Distinguish simulator tests, rendered-frame decoding, and physical Q scanner tests. Report unavailable hardware verification explicitly.

Deliver the two fork URLs and local paths, reviewed PR links, compatible commits, shared format specifications, test vectors, Q firmware artifact, web-app launch instructions, and reproducible test commands.

Implement mainnet functionality and verify it offline with suitable fixtures. Do not fund real wallets, broadcast mainnet transactions, flash hardware, or publish releases during automated execution without a separate instruction.