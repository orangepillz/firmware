# Foundation validation record

Recorded 2026-12-05 against Coldcard base
`fab5f64a8346e9a1d71d0792e49bb0f1ca9422a8`. This PR changes no device code.
Reference contract tests are distinct from future tests of Q PQSB implementation.

## Reference

Python 3.13.1, Rust/Cargo 1.96.0, Apple Clang 21.0.0, macOS ARM64.
Reference SHA: `944bc932151ea61bfd4774b6855a36a2b96b62bb`.

```sh
cd ../pqsb-reference/pqai-btc-everything/implementation-app
(cd verifier && cargo build --release --locked)
sh solver/build.sh
python3 tests/run.py
python3 tests/pins.py
cd ../../../firmware
python3 tools/pqsb/reference.py --reference ../pqsb-reference --consensus
```

- Verifier build: passed, using committed Cargo.lock and
  `bitcoinconsensus 0.106.0+26.0`.
- Native solver builds: portable CPU, ARM SHA and Metal passed. CUDA skipped
  because nvcc is absent. Metal runtime compilation was used (no `xcrun metal`).
- Upstream general suite: **0 failed, 0 skipped** with the built solvers.
  Before solver installation: 0 failed, 4 explicitly reported solver skips.
- Upstream pins suite: **0 failed**, including the public mainnet fixture and
  Bitcoin Core consensus-library checks.
- Focused fork harness: **9 tests passed**, with required consensus verification;
  all 13 parameter-layout vectors and both public constructions exercised.
- A sandboxed solver run failed with `Metal: no GPU`; the same tests passed
  outside the sandbox. This is an environment restriction, not a protocol result.

These are offline tests. No node was run, no mainnet transaction was submitted,
and script-library acceptance is not full node/mempool acceptance.

## Q build

Required direct submodules are pinned by the firmware gitlinks:

| Dependency | Commit |
| --- | --- |
| ckcc-protocol | `650c54b5215a7cfe077cd02bb83c884aa984d32c` |
| libngu | `4d9af8424ac9183cb3cbb546978c4d05190231e9` |
| MicroPython | `3d227feca2b5067fbd024a30d7118cf148d0d3df` |
| mpy-qr | `11347d83f4eb325b10676a4eb8e17deccfe0df44` |

The Q native setup and mpy-cross build passed. Host setup uses an isolated Python
3.11 environment with click 8.3.1, ecdsa 0.19.1, namedlist 1.8, pyusb 1.3.1,
six 1.17.0, wheel 0.45.1, and editable local `cli/` for signit. Native autotools:
autoconf 2.73, automake 1.20 and libtool 2.6.2. Upstream setup applies its existing
libngu patches; those generated dependency worktree changes are not new gitlinks.

```sh
python3.11 -m venv ../.venv-build
. ../.venv-build/bin/activate
pip install click==8.3.1 ecdsa==0.19.1 namedlist==1.8 pyusb==1.3.1 six==1.17.0 wheel==0.45.1
pip install --no-build-isolation --no-deps -e cli
MPY_CFLAGS='-Wno-unused-but-set-variable -Wno-array-bounds -Wno-error=unknown-warning-option -Wno-error=deprecated-non-prototype -Wno-error=bitwise-instead-of-logical -Wno-unterminated-string-initialization -Wno-gnu-folding-constant'
make -C external/micropython/mpy-cross CFLAGS_EXTRA="$MPY_CFLAGS"
cd stm32
make -f Q1-Makefile setup
make -f Q1-Makefile DEBUG_BUILD=0 all
```

Initial environment blockers, reproduced without changing source:

1. Docker is installed but its daemon is stopped; `docker info` cannot connect.
2. Installed devkitARM GCC 14.2.0 first stops on MicroPython's intentional stack
   address capture (`-Werror=dangling-pointer`). Setting the environment variable
   `CFLAGS_EXTRA='-Wno-error=dangling-pointer -Wno-error=enum-int-mismatch'` retains
   the board's appended configuration and allows compilation to reach linking.
3. Linking then fails because devkitARM's `libgcc.a` lacks compatible VFP argument
   ABI objects (`_popcountsi2.o`, `_udivmoddi4.o`). A proper ARM embedded hard-float
   multilib toolchain is required; do not suppress this linker error.

The replacement ARM GNU Toolchain 15.3.Rel2 (GCC 15.3.1 20260627) built the
unchanged Q successfully, including `rng-code-check`. The official macOS ARM64
package SHA256 is `779972fa545f738bfbba2ff0ae44d5ad7510b00cfb414702974844ba625412f3`.
It was extracted into the workspace using `pkgutil --expand-full`, without
replacing the system compiler. Preserve the failed build directory separately,
then rebuild from a fresh `build-COLDCARD_Q1` directory with this toolchain first
on PATH and the same environment CFLAGS_EXTRA above.

ELF: text 1,175,200 bytes; data 188; bss 27,484. These are link-time section sizes,
not measured peak runtime memory. `make -f Q1-Makefile firmware-signed.dfu` and
`signit check firmware-signed.bin` passed: key 0, Q1 compatibility, correct ECDSA
signature. The resulting baseline DFU is 1,179,957 bytes, SHA256
`da4231f5768519eaf980c38436adef6c7075904e4e938925a2aa5b62c2d8a3eb`.
The signed BIN is 1,179,648 bytes, SHA256
`f8a8fc529e227aff1a31afe04d9bf30b8fc2c9107e0ac738e815061b2a28074c`.
Signature timestamp: 2026-12-05 18:37:38 UTC. Signing embeds a current timestamp;
these are recorded artifact hashes, not a promise of bit-identical signed rebuilds.
Artifacts are retained locally under the task workspace's `artifacts/baseline/`.
They contain no PQSB feature and must not be presented as the final requested
firmware. No hardware was flashed and no release was published.

## Simulator

The unchanged simulator compiles successfully with the documented Clang flags
above and `PKG_CONFIG_PATH=/opt/homebrew/opt/libffi/lib/pkgconfig` on this host.
Without that pkg-config path, the vanilla Unix build fails to find `ffi.h`.
Headless Q startup and version/chain queries passed on testnet (`XTN`), mainnet
(`BTC`) and regtest (`XRT`), using isolated synthetic `--eff --segregate` state.
The simulator reports hardware `q1`; its version is the usual placeholder `5.x.x`.
Unix-domain socket binding required execution outside the sandbox.

```sh
cd unix
export PKG_CONFIG_PATH=/opt/homebrew/opt/libffi/lib/pkgconfig
make tools CFLAGS_EXTRA="$MPY_CFLAGS"
# make setup normally creates l-port, l-mpy and coldcard-mpy symlinks.
make CFLAGS_EXTRA="$MPY_CFLAGS"
./simulator.py --headless --q1 --eff --segregate --early-usb --mainnet
# In another terminal, use the socket path printed by that instance:
ckcc -c /tmp/ckcc-simulator-PID.sock version
ckcc -c /tmp/ckcc-simulator-PID.sock chain
# Regtest: replace --mainnet with --set chain=XRT; testnet: omit both.
```

Runtime packages: PySDL2 0.9.17, Pillow 12.0.0, pyaes 1.6.1, hidapi
0.14.0.post4 and editable pinned `external/ckcc-protocol`. Simulator binary
SHA256: `b2c9095b144596bc4fbea244d4547d06c8ec722ca37a4f7f75f9a785dad5ba8f`.
This validates build/startup/network selection only. Wallet regressions, GUI, QR camera/scanner transport,
physical Q performance and device power-cut behavior have not been tested.

## Focused CI

`.github/workflows/pqsb-reference.yml` runs the focused harness with mandatory
consensus verification, fixed Python and Rust versions, immutable action SHAs,
the pinned reference SHA, and Cargo's locked dependencies. It does not claim to
build Q firmware or run the full upstream solver suite. Hosted push and PR checks passed on initial head `3307844b`; updated heads must
pass again before merge.
