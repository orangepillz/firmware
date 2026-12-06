# Supported workflows and reproduction boundaries

Use the build procedure in
[artifact-reproduction.md](artifact-reproduction.md) and deliver the inspected
files with a generated external compatibility manifest. The checked-in pending
manifest template is an unfilled record, not a completed firmware artifact.

## Manual installation (not performed by these tests)

After independently checking the delivered manifest and development signature,
copy the inspected **Q1 `firmware-signed.dfu`** onto microSD. On a Q with adequate
power, choose **Advanced/Tools → Upgrade Firmware → From MicroSD**, select that
file, and compare the displayed version/date with the manifest. The device's
key-0 prompt warns that the firmware is signed by an external contributor, not
Coinkite. Installation requires the operator's explicit on-device approval;
the existing checksum, signature and bootloader checks remain active.

Use the firmware-only DFU, not unsigned build parts or a factory/bootloader image.
The retained upstream [developer instructions](../../README.md#building-the-firmware)
also describe USB loading. Neither loading method was exercised on physical
hardware for this delivery, and the automated reproduction commands do not flash
a device. After a deliberate installation, **Upgrade Firmware → Show Version**
checks the reported version; this does not replace file/signature verification.

Keep existing seed/passphrase backups and trusted signing history. Reinstalling
firmware or restoring words does not recreate missing PQSB one-time authority.
An existing ordinary wallet remains usable, but fresh v2 provenance requires the
new-wallet installation flow described below; an upgrade alone cannot grant it.

## Implemented parameter support

| Construction | Supported profiles | Networks |
| --- | --- | --- |
| SegWit pins / P2WSH | 64, 72, 80, 87, 88, 95 | main, regtest |
| Legacy bare script | 92, 100, 108, 116, 124, 132, 140 | main, regtest |

These are the 13 existing protocol profiles, without reduced test parameters.
Profile numbers describe classical work parameters, not guaranteed quantum
security. Parameter/layout/vector coverage across every profile is distinct from
running a full stochastic GUI signing search for every profile. Record exact
profiles exercised by each acceptance run. Regtest and mainnet have distinct
coordinate namespaces; firmware ordinary Testnet4 support does not add a PQSB
Testnet4 namespace.

Derivation v1 remains compatible and needs its original public account metadata
for recovery. New UI enrollment uses v2. Version 2 words and the exact passphrase
reproduce public identities and scripts without UID/counter backups. This is
**discovery recovery, not seed-only spending authority recovery**.

## Authority and device limits

Fresh v2 signing authority is available only immediately after the device's
fresh hardware-entropy wallet-generation flow, exact word installation checks,
optional PQSB setup, and fresh normal PIN sealing. Imported/restored words,
backup restore, temporary-seed promotion, an empty journal, or a second device
cannot recreate that permission. Skipping/canceling setup leaves the ordinary
Bitcoin wallet usable but loses this installation's provisioning opportunity.

The journal retains eight total accounts and sixteen lifetime vault records,
including unused allocations and signing tombstones. Normal v2 account indexes
are 0..7 per supported namespace and receive/change indexes 0..15, sequentially.
The smaller device-wide retention caps still apply. Allocations, change bindings
and distinct signed intents are not recycled after cancellation, reorg or backup
restore. Each vault admits one distinct authorized request; exact committed
result reexport is read-only. Review, bounded native search and independent
completion checks precede fresh-PIN durable commit; only committed bytes may be
exported. Unsupported imported-xprv contexts cannot stand in for a BIP39 binary
seed/passphrase context.

On the original device, public range discovery first seals a permanent freeze of
future v2 enrollment/allocation. Replacement discovery consumes a fresh normal
PIN epoch but creates no signing journal or provenance. Missing/stale history,
wrong PIN, restricted/trick/secondary contexts and context changes must not grant
signing permission. Chain unspent status cannot prove a prior signature was
never privately disclosed. See [recovery-v2.md](recovery-v2.md),
[authority.md](authority.md) and [engine.md](engine.md).

A complete ordinary-range public sweep contains 3,328 vaults per network:
13 profiles × 8 accounts × 2 roles × 16 indexes. Empty gaps do not stop the sweep.
A public resume cursor is optional convenience, not an authority record; skipped
prefixes must already have been imported or regenerated. Wrong passphrases can
produce valid empty scans. Neither finite coordinate coverage nor complete
chain coverage proves no funds exist outside that coverage.

## Watch-only companion

Use the final manifest's compatible companion checkout. From
`pqai-btc-everything/implementation-app`, build the public consensus verifier:

```sh
(cd verifier && cargo build --release --locked)
```

Launch explicitly in watch-only mode (Python 3.12 or later):

```sh
python tools/pqsb_app.py --watch-only --no-browser \
  --watch-db /absolute/path/to/public-wallets.sqlite3 \
  --core-regtest-url http://127.0.0.1:18443 \
  --core-regtest-cookie /absolute/path/to/isolated-core/regtest/.cookie \
  --watch-consensus-verifier /absolute/path/to/implementation-app/verifier/target/release/qsb_verify
```

The cookie and database paths are placeholders to replace. The process prints a
private loopback access URL. Cookies remain in the backend; do not include them
or access tokens in artifacts. The explicit watch-only branch cannot invoke the
old demo's key generation, deposit-key management or host PQSB solver. Import
Q-exported public J/NDJSON, verify identity and receiving address or exact bare
script on Q, and transfer PSBTs as BBQr P or microSD. Missing consensus verification
must not produce a verified/broadcastable result.

For mainnet **read-only observation**, configure the corresponding
`--core-main-url http://127.0.0.1:8332` and `--core-main-cookie` against the user's
synchronized archival local node. Complete initial history needs archival blocks;
no txindex or explorer fallback is required. This documentation does not start a
mainnet node or authorize a transaction broadcast. The application has a separate
explicit verified SegWit broadcast action; reproduction/acceptance commands here
do not invoke it. Legacy requires a separate accepting-miner workflow and is not
ordinary-relay compatible, even when consensus-valid.

Merged companion protocol references (relative to the companion checkout):

- `pqai-btc-everything/implementation-app/docs/coldcard-protocol/watch-app.md`:
  launch flags, receive/payment workflows and verifier configuration.
- `.../watch-chain.md`: archival scanning, freshness, reorgs, tracked external
  funding inputs and isolated Core test semantics.
- `.../discovery-v2.md`: strict bounded J/NDJSON formats, finite coverage,
  quarantine, bulk scan/cancel/restart and recovery limitations.
- `.../psbt-v1.md` and `.../transport.md`: compatible PSBT and BBQr contracts.

Treat the selected commits and source-bound acceptance evidence as authoritative.
Protocol descriptions alone do not establish that a particular binary passed
its acceptance tests.

## Isolated Core and GUI reproduction

The F6 harness owns a fresh regtest datadir, cookie and random loopback RPC port.
Its configuration is explicit `-regtest -server=1 -listen=0 -connect=0 -dnsseed=0
-discover=0 -networkactive=0 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -txindex=0
-prune=0`, with a test fallback fee and `-acceptnonstdtxn=0` for ordinary SegWit.
Only the test harness creates a disposable conventional faucet wallet. It stops
its own node; it never uses the user's default Bitcoin directory.

For Legacy, `--legacy-nonstandard` selects a separate permissive test node.
`acceptnonstdtxn=1` alone still does not make the Legacy OP_CODESEPARATOR spend
relay-standard. The explicit isolated miner path uses `generateblock` to test
consensus; it does not weaken the script predicate or claim standard relay.
Use the landed F6 `testing/pqsb/INTEGRATION.md` and `RECOVERY.md` for exact live
regtest, ordinary wallet and replacement-device commands.

For offline mainnet-format acceptance, from the firmware checkout:

```sh
export COLDCARD_SIM_BINARY="$PWD/external/micropython/ports/unix/coldcard-mpy-pqsb-frozen"
export COLDCARD_SIM_HEAP=512k
python testing/pqsb/test_mainnet_flow.py --companion ../pqsb \
  --consensus-verifier /absolute/path/to/implementation-app/verifier/target/release/qsb_verify \
  --construction segwit-pins --output /absolute/path/to/new-mainnet-segwit-evidence
```

Legacy is explicit: change to `--construction legacy`, use a fresh evidence
directory and optionally `--search-timeout 3600`. This exercises v2 fresh setup,
actual BTC chain selection, public J LCD/SD export, synthetic funding, full Q
review/native search/fresh PIN commit, actual P/T QR/SD equality, consensus,
mutation/replay rejection and exact reexport. It starts no Core node and cannot
spend its invented funding prevout. Every run owns one simulator/client; attaching
a second client invalidates its encrypted session. `progress.json` is not a
pass—require final `evidence.json` and successful process exit. Interrupted or
orphaned attempts remain incomplete and must not be counted as acceptance.


## Recorded mainnet-format acceptance

The completed offline v2 GUI tests used firmware production source
`8c878e484276fb69e64db4f23d982179d17e066a`, companion
`231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`, and frozen simulator SHA256
`db5d26817354a52be7b936628fb5f660be1c48eb81abe2d80d724ebdfa17414f`.
These identify tested source and a simulator executable, **not a final Q DFU**.
The later documentation-only review head does not change that binary identity.

| Construction/profile | Native search | Total GUI test | Evidence |
| --- | --- | --- | --- |
| SegWit pins 64 | 6.133 s | 39.865 s | [SegWit result](../../testing/pqsb/evidence/mainnet-segwit-review6-01.json) |
| Legacy 92 | 1,467.410 s | 1,557.298 s | [Legacy result](../../testing/pqsb/evidence/mainnet-legacy-review6-06.json) |

Both tests used a 512 KiB simulator heap and verified fresh v2 provenance,
actual Bitcoin chain selection, receive/change J exports, real native signing,
fresh-PIN commit, P/T LCD-QR-to-SD equality, independent consensus verification,
altered-output rejection, distinct-intent replay rejection and exact committed
result reexport. [The evidence index](../../testing/pqsb/evidence/mainnet-manifest.json)
records the immutable result-file hashes. Search time is fixture- and machine-
dependent; these observations are not guarantees for other profiles or devices.

These tests used public synthetic funding without a mainnet node or broadcast.
SE, flash, external PSRAM and scanner transport were explicit simulator models.
They do not validate physical Q performance, optics or power-cut durability.
Live regtest and ordinary-wallet results are separate acceptance records covered
by [the integration tests](../../testing/pqsb/INTEGRATION.md), not inferred from
these offline transactions. The qualified development build is identified in [delivery-record.md](delivery-record.md)
and its generated external artifact manifest.
