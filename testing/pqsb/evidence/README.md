# Historical F6 acceptance evidence

These are byte-identical copies of successful public JSON records. They retain
original source identifiers, binary hashes, metrics and historical absolute paths;
those paths are provenance, not runtime dependencies. `manifest.json` maps each
copy to its original workspace-relative path and SHA256. No database, video,
process log, secret pool or private key is included. Public ordinary-wallet xpubs
and public transaction identifiers belong to deliberately compromised fixtures.

All runs exercise native Q simulator code with modeled secure element/flash and
isolated regtest Core. Camera exchange uses rendered native LCD pixels and browser
fake-camera input; it is not physical camera/optics or physical-device evidence.
Successful historical runs do not validate later source or harness revisions.
The `8c878` ordinary Bitcoin, SegWit and Legacy reruns are included separately.
Offline mainnet validation is recorded separately with F7.

| Run | Firmware recorded | Result / host elapsed |
| --- | --- | --- |
| Recovery run09 | `f21899459f136a9d0c92080d47584edcb4cf8d55` | 3,328 vaults / 104 wallets; four funded matches; four missing-authority denials; 938.229 s |
| SegWit review6-01 | `f21899459f136a9d0c92080d47584edcb4cf8d55` | Consensus, ordinary mempool acceptance, mining, browser exchange, replay/reorg/re-export; 88.950 s |
| SegWit review6-02 | `8c878e484276fb69e64db4f23d982179d17e066a` | Consensus, standard mempool/mining, actual browser BBQr, replay/reorg/re-export; 74.987 s |
| Ordinary review6-01 | Not recorded in original JSON | P2WPKH ECDSA, independent mutation rejection, ordinary mempool/mining; 16.532 s |
| Ordinary review6-02 | `8c878e484276fb69e64db4f23d982179d17e066a` | P2WPKH ECDSA, independent mutation rejection, ordinary mempool/mining; 13.531 s |
| Upstream portable-02 | `f21899459f136a9d0c92080d47584edcb4cf8d55` | Unchanged BIP39 suite runner exit 0; 26.332 s |
| Legacy review6-03 | `8c878e484276fb69e64db4f23d982179d17e066a` | Consensus, explicit isolated miner, browser exchange, replay/reorg/re-export; 823.688 s (598.758 s search) |
| Legacy review6-02 | `da21d3ae18f00cbf7f786e412a2262450fb9041b` | Consensus and explicit isolated miner, browser exchange, replay/reorg/re-export; 459.643 s (253.458 s search) |

Recovery run09, SegWit review6-01 and upstream portable-02 identify binary SHA256
`3a31ad5d4fa67fc98a70034cb7bd1b2d44c7b7688d1e68f6ad20ed3e3adc8b06`.
Legacy identifies
`81e899e8ba1c1633a133e59b3e17011ea2f727db15ba407a418123d3c07c0425`.
Ordinary review6-02 identifies binary SHA256
`db5d26817354a52be7b936628fb5f660be1c48eb81abe2d80d724ebdfa17414f`,
companion `231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`, 512 KiB and clean tracked
production sources, with explicit bech32 dependency patch entries.
The earlier ordinary review6-01 record lacks commit/binary metadata; its directory name does not
establish either. Missing companion commits or heap fields in older records have
not been backfilled. Recovery's summary records 512 KiB and clean tracked sources.
Legacy correctly records ordinary-policy rejection for OP_CODESEPARATOR; its
successful explicit miner path is not standard relay support.

## Historical dirtiness flag

Legacy's original `firmware_dirty: true` is preserved. The run coordinator
reported that expected initialized libngu dependency patches caused this flag,
while tracked production sources were clean at the recorded `da21d3ae` commit.
This is supplemental coordinator context: the original boolean cannot separate
production-source edits from submodule edits. New harness captures record both
source status and per-submodule tracked patches separately. No historical record
has been rewritten to resemble the newer evidence schema.

## Commands and success criteria

Portable reproduction commands are in [INTEGRATION.md](../INTEGRATION.md) and
[RECOVERY.md](../RECOVERY.md), with explicit firmware/binary/Core/companion paths.
They are reproduction templates, not recovered exact historical shell invocations.
Use the source commit and corresponding binary identified by each record when
reproducing that version; the current harness has additional metadata/heap guards.

| Check | Entry point / selection |
| --- | --- |
| Recovery | `recovery.py --legacy-nonstandard`, explicit `COLDCARD_SIM_HEAP=512k` |
| SegWit | `test_regtest_flow.py --construction segwit-pins` |
| Legacy | `test_regtest_flow.py --construction legacy --legacy-nonstandard` |
| Ordinary | `test_ordinary_regtest.py --heap 512k` |
| Upstream BIP39 | `upstream_wallet.py`, explicit pinned secp library and test interpreter |

Recovery success requires `status == "passed-core-recovery-flow"` and exit 0;
intermediate evidence files are not success. Live/ordinary records are final
post-assertion outputs and retain individual result flags. Upstream records its
subprocess return code. Recovery does not prove restored spending authority:
missing trusted original history deliberately prevents signing. Its finite
account/profile/index coverage does not establish coverage outside those bounds.

## Original artifact hashes

| Copied artifact | Bytes | SHA256 of original and copy |
| --- | ---: | --- |
| `recovery-run09/evidence.json` | 4135 | `1184601b852c9efd81560b30bf100aebe6c05db2f729f2048801a794273ec9df` |
| `recovery-run09/summary.json` | 1433 | `c5b2b1dd5d757437f5473620037bfe6ad3ce4433750825d4bd5a0900104cc30b` |
| `segwit-review6-01/evidence.json` | 2922 | `79d5ca711b54c5f6e3ccab984a18adaf7e37b154a078db42d56ce37bbca48e19` |
| `ordinary-review6-01/evidence.json` | 1197 | `8e9890be281fbea725e37530bcfd6ae7aecc6fa93a7d9d80b0f52a3cce4b5caa` |
| `upstream-portable-02/evidence.json` | 401 | `de26fa28a8b6edc2945e8c87c6f0c3dca56b89d8c2c01205a94e809e6f0d1ce5` |
| `legacy-review6-02/evidence.json` | 3011 | `743d8f6677ae17598ae281f7d4043647a4d33a16e38f0dee4a0c6704fa227a71` |
| `ordinary-review6-02/evidence.json` | 4204 | `dd3b746ae097596f68681cd18820452a6bfb6b2bb423da5e9060bee42b7e244a` |
| `segwit-review6-02/evidence.json` | 5759 | `b3d6abe0e46671777d046745465491e5e67c0dea4fa4e7ca304cb8cedfce36a8` |
| `legacy-review6-03/evidence.json` | 5848 | `18b14fff9024e7566b236e2f1df4f999313eb8e187b9585855c1680dd7f51f31` |
