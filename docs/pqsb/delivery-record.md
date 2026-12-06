# Qualified Q development build

This record identifies the inspected development artifact delivered with
[firmware PR 8](https://github.com/orangepillz/firmware/pull/8). It is signed by
public development key **0**, is **vendor-unsigned**, and contains Q1 firmware
only, not a bootloader or factory image. No physical flashing, real funding,
mainnet broadcast or release publication was performed.

## Source and file identity

- Build source: `3ac9d546ee620f80dd44f7eef4779d2d3e0e43b4`, independently reviewed CLEAN.
- Compatible companion runtime: `231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`.
- Version: `1.5.3Q`; signing timestamp: `2026-12-06 01:51:41 UTC`.
- Q runtime source matches acceptance-tested `8c878e484276fb69e64db4f23d982179d17e066a`.
  Subsequent changes contain acceptance harnesses, documentation and artifact
  verification tooling. This receipt itself is later than the built source.

| File | Bytes | SHA256 |
| --- | ---: | --- |
| `firmware-signed.dfu` | 1,311,029 | `f20b68a5e86ab28cd7a7a0a3f7a58dd343a674395eb714834a08568d722a525c` |
| `firmware-signed.bin` | 1,310,720 | `307a58e1fac0aba4840e1977fe43b29684a30aca73d1abcfe04e59bc6572dd8a` |
| `firmware.elf` | 8,895,220 | `4e54af3bd48d741d82de3dfe0b3c4f478a1ada5b25ccb87d7764a500652e27c1` |

The external delivery bundle `pqsb-q-final-3ac9d546` contains these files,
unsigned build parts, public verification key, verifier, logs, source-specific
evidence and a generated `artifact-manifest.json`. The repository's manifest
template is intentionally unfilled; use the generated delivery record for the
actual tool/dependency/patch/file hashes. Signing timestamps and generated build
metadata mean that bit-identical signed rebuilds are not promised.

## Build and inspection

The fresh isolated checkout used pinned submodules, ARM GNU Toolchain 15.3.Rel2
(GCC 15.3.1), `Q1-Makefile`, and `DEBUG_BUILD=0`. Build and RNG checks passed.
ELF sections: text **1,305,132**, data **188**, BSS **27,484** bytes. These are
link-time section sizes, not peak runtime heap measurements.

Both `signit check` logs explicitly report key 0, Q1 compatibility and
`ECDSA Signature: CORRECT`. The independent verifier also passed on both the
original build outputs and copied delivery files: exact header/version/length,
key-0 ECDSA, one DFU image at `0x08020000`, CRC, BIN/DFU payload equality, and
exact unsigned-build correspondence. Source and dependency patches are retained
separately; expected upstream setup patches are not described as pristine.

See [artifact-reproduction.md](artifact-reproduction.md),
[artifact-checklist.md](artifact-checklist.md), and
[manual installation/workflows](delivery-workflows.md). Physical installation
and bootloader behavior remain untested on a Q device.

## Acceptance scope

| Test | Firmware source | Host elapsed |
| --- | --- | ---: |
| SegWit regtest, actual browser/native LCD BBQr, standard mempool/mining | `8c878e48` | 74.987 s |
| Legacy regtest, actual browser/native LCD BBQr, explicit isolated miner | `8c878e48` | 823.688 s |
| Ordinary P2WPKH signing, consensus and mining | `8c878e48` | 13.531 s |
| Offline mainnet SegWit signing/export/consensus | `8c878e48` | 39.865 s |
| Offline mainnet Legacy signing/export/consensus | `8c878e48` | 1,557.298 s |
| Seed/passphrase-only replacement discovery, fresh companion | `f2189945` | 938.229 s |

The current signing tests share frozen simulator SHA256
`db5d26817354a52be7b936628fb5f660be1c48eb81abe2d80d724ebdfa17414f`
and a 512 KiB heap. They include modified-output/replay rejection and exact
committed re-export. Legacy search took 598.758 seconds on regtest and
1,467.410 seconds for the offline mainnet fixture. These timings are specific
to the fixtures and host; they do not predict physical-Q or higher-profile cost.

All 52 v1/v2 native secret/public vectors remain exact across all supported
network/profile combinations. Full stochastic GUI searches exercised SegWit 64
and Legacy 92, not every profile. The unchanged upstream BIP39 subset passed
29 tests on the separately recorded `f2189945` binary. Retained JSON evidence
keeps each historical source/binary pair explicit rather than relabeling it.

Replacement discovery regenerated 3,328 vaults across 104 wallets and found all
four funded receive/change/account/construction fixtures without original
exports, UID/counter data or a companion database. All four spending requests
were refused because replacement B lacked trusted signing history. This proves
seed/passphrase-only discovery within the documented bounds; it does **not**
establish safe seed-only spend recovery. See [recovery-v2.md](recovery-v2.md).

Physical scanner optics, Q search speed, secure-element behavior and power-loss
durability remain unmeasured. Simulator SE/flash models and browser fake-camera
tests are not physical-device validation or an independent security audit.
