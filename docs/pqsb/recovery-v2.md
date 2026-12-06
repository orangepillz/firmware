# Seed-only discovery and signing authority

Version 2 separates deterministic wallet identity from device-local permission to
sign. The authoritative encodings, public-wallet fields, PSBT proprietary fields
and discovery requests live in the companion's `docs/coldcard-protocol/` directory.
Version 1 remains byte-compatible and requires retained public account coordinates
for recovery; a v2 scan cannot discover an unknown v1 UID/enrollment namespace.
No funded account is migrated or silently reinterpreted.

## Replacement Q

Restore the original BIP39 words and original passphrase, if any, on the replacement
Q. Select the intended Bitcoin network. Open **PQSB → Discover funds**. No original
Q, UID, enrollment counter, public export, companion database, account identifier,
random salt or extra recovery secret is required for v2 discovery.

Use **Full finite microSD sweep** for the ordinary supported range, or use a
companion-generated JSON/BBQr J request for a small preview or explicit expansion.
The fresh primary PIN protects the discovery session and advances its authorization
epoch. It does not create a journal or signing permission on a replacement device.

A full sweep covers accounts 0..7, receive and change indexes 0..15, both
constructions and all 13 profiles on the selected network: 3,328 public vaults.
It scans every index in that range; empty gaps do not stop enumeration. Normal
v2 allocation is sequential within those bounds. The smaller device-wide journal
retention caps still apply: eight total accounts and sixteen lifetime vault records,
including unused allocations and signing tombstones. Nothing is recycled.

Q streams public batches as NDJSON, one vault at a time, with progress, cancellation,
readback and a bounded public resume cursor. A cursor is only a convenience: losing
it requires restarting enumeration, not recovering another secret. A resumed export
explicitly skips its prior prefix; the companion must still have imported that
prefix or the user must start from zero. No host cursor or requested interval grants
signing authority. QR supports targeted J requests and J public responses; broad
sweeps should use microSD.

Import the public NDJSON into a fresh watch-only companion and scan the configured
archival Bitcoin Core backend. Importing is incremental and idempotent: cancelled
imports retain validated earlier lines, and reimporting the same file is safe.
The companion associates reconstructed scripts and discovered UTXOs with their exact
version/network/profile/account/role/index, and places those coordinates in spending
PSBTs. Q independently reconstructs ownership and scripts before any signing search.

The companion reports imported coordinate coverage separately from chain coverage.
A finite scan is never proof that no funds exist outside its ranges. To inspect
sparse or deliberately nonstandard historical coordinates, request explicit larger
account/index intervals, each bounded to 64 vaults, and import/rescan those results.
A wrong passphrase selects a different wallet and can produce a valid empty scan;
it cannot be detected from an empty result alone. Mainnet and regtest namespaces
are separate and must be scanned separately.

## What recovery does not establish

Seed restoration recovers keys and public scripts. Discovery locates outputs in
scanned ranges. Neither establishes that signing material was never disclosed.
A signed transaction may have remained private and never appeared in a mempool or
block. Unspent status, fresh device UID, empty journal and successful rescan do not
establish one-time signing authority.

Recovered wallets therefore remain discovery-only when trusted original signing
history is unavailable. The companion can prepare a no-change sweep PSBT, but
preparation is not permission: replacement Q refuses to sign old vaults without
valid original authority. Safe spend recovery from seed alone is not established
for this construction. Do not describe discovery-only recovery as full spend
recovery. Public backups preserve labels/coverage but cannot restore this authority.

## Fresh wallets and multiple devices

New v2 signing authority can be sealed only immediately after Q generates a new
wallet using its existing hardware-entropy path, approves the exact words, installs
them and completes the optional fresh-PIN setup. Cancellation or failure leaves the
ordinary Bitcoin wallet usable but permanently loses this provisioning opportunity
for that installation. Imported words, restored backups, dice-only import, temporary
seed promotion and an empty journal cannot recreate it. The source binding is
internal authenticated metadata, not a new secret or mandatory discovery backup.

The provenance record binds the exact primary seed source; accepted passphrases
have separate deterministic namespaces. Fresh v2 enrollment requires that source
and authenticated local history. Ordinary v1 accounts remain compatible; the new
account menu creates v2 accounts only.

Two devices with the same seed/passphrase and coordinates derive the same vaults.
Their independent journals do not coordinate use. A restored second device has no
fresh v2 allocation/signing authority. Historical allocations that never appeared
on-chain cannot be inferred from a rescan. On an original device, starting public
range discovery permanently freezes further v2 enrollment/allocation before any
unallocated coordinates are exported; existing trusted spend/result records remain
usable. Hiding a journal cannot evade this rule: even missing/stale-history
discovery advances a verified authentication epoch, making any hidden old snapshot
stale. A discovery grant expires on context switch, further authentication, exit
or restart; each file line and animated QR frame checks it.

## Measurements and validation scope

The native host simulator generated the full 3,328-vault public sweep with a
512 KiB MicroPython heap: 35,378,528 NDJSON bytes in 202.220 seconds, with every
batch accepted by the companion parser. Final sampled heap was 143,584 allocated /
374,560 free, not peak usage, a loaded Q screen measurement or physical-Q timing.
Actual physical Q derivation, scanner optics, flash fault durability and SE behavior
remain unmeasured. QR frame dwell alone makes full sweeps take hours; microSD avoids
that transfer cost. Mainnet archival scan runtime is a separate backend cost.

The loaded Q simulator exposed a Legacy derivation bottleneck in the original
Python SHA-1 opening hash. The native engine now exposes the same bounded hash
using the existing linked Cifra implementation. It accepts at most 73 bytes,
borrows the caller-owned opening, erases its hash context before allocating the
public result, and erases its local digest on success or allocation failure.
The caller still erases the opening. Cifra's private compression temporaries and
compiler-managed register/stack spills are outside this wrapper's erasure
guarantee. No algorithm, derivation version, coordinate, or commitment changes.
The original bounded Python implementation remains for older test simulators;
native execution failures are never hidden by falling back.

Companion R-C is pinned to merged commit
`231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`. Its isolated Core benchmark imported
104 wallets / 3,328 vaults in 66.990 seconds, scanned 102 blocks in 12.317 seconds,
and restarted from SQLite in 0.741 seconds. These short-chain host measurements
do not establish full-mainnet runtime or storage requirements. The companion
documents per-wallet checkpoint storage and repeated parser/hash-check costs.

From the firmware checkout, after building the frozen simulator:

```sh
python testing/pqsb/test_provenance.py
python testing/pqsb/test_discovery_ux.py
python testing/pqsb/test_versions.py --companion ../pqsb
python testing/pqsb/test_sha1.py \
  --simulator external/micropython/ports/unix/coldcard-mpy-pqsb-frozen
python testing/pqsb/test_discovery.py --companion ../pqsb --firmware . \
  --simulator external/micropython/ports/unix/coldcard-mpy-pqsb-frozen
```

The discovery driver verifies immutable v1 and v2 fixture hashes, runs all 52
native secret/public vectors at 512 KiB, and imports a 64-vault public stream into
the actual companion. Add `--sweep` for the isolated 3,328-vault generation test;
this is separate from the loaded replacement-Q GUI acceptance workflow.

Native v1/v2 vectors, source separation, malformed requests, cancellation, output
bounds, authority fault models and ordinary Bitcoin signing regressions are tested
separately from full replacement-device acceptance. The final execution record must
identify the exact passing Q/companion commits and replacement-device evidence
before calling seed-only recovery complete.

### Replacement-device acceptance record

The complete isolated regtest workflow passed with firmware
`f21899459f136a9d0c92080d47584edcb4cf8d55` and companion
`231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`, using a 512 KiB frozen Q simulator
(binary SHA-256 `3a31ad5d4fa67fc98a70034cb7bd1b2d44c7b7688d1e68f6ad20ed3e3adc8b06`).
Replacement B used a different UID, erased local journal, actual mnemonic-entry
UI and the original passphrase. Its fresh companion received no original public
export, account identifier, database, UID or counter.

B generated and read back 35,378,528 bytes covering 3,328 vaults in 104 wallets.
The complete workflow took 938.229 seconds; the bulk scan took 28.107 seconds
with 106 block-body fetches and 10,918 cache hits. All four funded fixtures were
found with identical scripts, identities and outpoint-to-coordinate mappings:
Legacy 92 account 0 receive 0; SegWit 64 account 0 receive 7 and change 3;
SegWit 64 account 1 receive 2. Wrong-passphrase emptiness, an initially empty
0–3 range followed by expansion to 4–7, cancellation and a fresh seed-only
restart also passed. Every recovered spending PSBT was rejected on B with
missing trusted authority history; its journal remained erased.

This proves seed/passphrase-only discovery within the documented bounds, not
full spend recovery or physical-device behavior. Later Legacy memory fixes
release duplicate signing state, avoid discarded script copies, and check
duplicate commitments against existing public rows instead of growing a hash
set. All 52 v1/v2 native vectors remain exact at `8c878e48`. The recovery-tested
commit is retained above rather than relabeling that run as a later-source test. The
portable recovery harness and machine-readable acceptance record are delivered
with F6. Live Legacy regtest also passed at `8c878e48` / companion `231da9b2`: 823.688
seconds total, including 598.758 seconds of search, with native LCD/browser-camera
P/T exchange, consensus validation, explicit isolated miner submission, reorg,
replay rejection and exact re-export. Its frozen simulator SHA-256 is
`db5d26817354a52be7b936628fb5f660be1c48eb81abe2d80d724ebdfa17414f`.
Offline mainnet Legacy passed on the same binary with synthetic funding only:
1,557.298 seconds total, including 1,467.410 seconds of native search, genuine
PSBT/LCD BBQr return, independent consensus verification, mutation/replay
rejection and exact re-export. No mainnet broadcast was performed. Current-build
SegWit regtest passed in 74.987 seconds, offline mainnet SegWit in 39.865 seconds,
and ordinary P2WPKH regtest signing/mining in 13.531 seconds. These are host
simulator observations, not physical-Q timing guarantees.
