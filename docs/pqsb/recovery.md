# Seed-only discovery and signing authority

The sole protocol is enumerable version 1. The authoritative encodings, public
wallet fields, PSBT proprietary fields and discovery requests live in the
companion's `docs/coldcard-protocol/` directory. This greenfield protocol uses
`PQSB` domains and `pqsb-*` public formats.

## Replacement Q

Restore the original BIP39 words and original passphrase, if any, on the replacement
Q. Select the intended Bitcoin network. Open **PQSB → Discover funds**. No original
Q, UID, enrollment counter, public export, companion database, account identifier,
random salt or extra recovery secret is required for discovery.

Use **Full finite microSD sweep** for the ordinary supported range, or use a
companion-generated JSON/BBQr J request for a small preview or explicit expansion.
The fresh primary PIN protects the discovery session and advances its authorization
epoch. It does not create a journal or signing permission on a replacement device.

A full sweep covers accounts 0..7, receive and change indexes 0..15, both
constructions and all 13 profiles on the selected network: 3,328 public vaults.
It scans every index in that range; empty gaps do not stop enumeration. Normal
allocation is sequential within those bounds. The smaller device-wide journal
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

New signing authority can be sealed only immediately after Q generates a new
wallet using its existing hardware-entropy path, approves the exact words, installs
them and completes the optional fresh-PIN setup. Cancellation or failure leaves the
ordinary Bitcoin wallet usable but permanently loses this provisioning opportunity
for that installation. Imported words, restored backups, dice-only import, temporary
seed promotion and an empty journal cannot recreate it. The source binding is
internal authenticated metadata, not a new secret or mandatory discovery backup.

The provenance record binds the exact primary seed source; accepted passphrases
have separate deterministic namespaces. Fresh enrollment requires that source
and authenticated local history. The account menu creates sequential enumerable accounts only.

Two devices with the same seed/passphrase and coordinates derive the same vaults.
Their independent journals do not coordinate use. A restored second device has no
fresh allocation/signing authority. Historical allocations that never appeared
on-chain cannot be inferred from a rescan. On an original device, starting public
range discovery permanently freezes further enrollment/allocation before any
unallocated coordinates are exported; existing trusted spend/result records remain
usable. Hiding a journal cannot evade this rule: even missing/stale-history
discovery advances a verified authentication epoch, making any hidden old snapshot
stale. A discovery grant expires on context switch, further authentication, exit
or restart; each file line and animated QR frame checks it.

## Validation scope

The native 512 KiB simulator checks all 26 mainnet/regtest construction/profile
vectors, bounded streaming, context cancellation and root cleanup. Complete
replacement-device and signing acceptance records identify their exact source
and binary; historical records do not qualify a changed protocol. Physical Q
scanner optics, flash fault durability and secure-element behavior remain
unmeasured. Simulator results are not physical-device qualification.
