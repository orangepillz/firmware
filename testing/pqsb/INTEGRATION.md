# Q and watch-only integration tests

These opt-in tests use the actual frozen Q Python/native implementation at a
512 KiB heap. Secure-element authentication, internal flash, scanner input and
external PSRAM are explicit simulator models. They do not qualify physical Q
timing, scanner optics or power-fault durability.

Each invocation owns a separate simulator and USB client. Never attach another
client while it runs: that resets the encrypted USB session. Use a fresh output
directory. Live-payment tests write public `progress.json`, then final
`evidence.json` on success. Recovery updates `evidence.json` throughout: its
status must be `passed-core-recovery-flow`; file existence alone is insufficient. All wallet fixtures are deliberately compromised.

## Dependencies

Build the frozen simulator using `make frozen-q-ui` in `unix/`. Install the normal
simulator/`ckcc` dependencies and Pillow in the test Python environment. The
recorded upstream-suite environment uses Python 3.11.5; use Python 3.11 with the
pinned upstream requirements. Python subprocess defaults use the invoking
interpreter; explicit interpreter flags remain available. Browser
tests use Playwright 1.58.2 and Chrome; set `NODE_PATH` to its installed modules
and optionally `CHROME_BIN` to Chrome. Use the companion's locked consensus
verifier and Bitcoin Core 32.1 binaries. The tests create their own Core data
directories, random localhost RPC ports, cookies and disposable faucet wallets;
P2P networking is disabled. They never connect to an existing wallet or node.

From the firmware checkout, set the simulator binary and heap:

```sh
export COLDCARD_SIM_BINARY="$PWD/external/micropython/ports/unix/coldcard-mpy-pqsb-frozen"
export COLDCARD_SIM_HEAP=512k
```

Live-payment tests default to `512k` and reject other heap settings. Ordinary
Bitcoin acceptance defaults to `--heap 512k` and rejects other values; the upstream
runner always selects `512k`. Recovery requires the explicit environment setting.
New evidence records the selected heap, source commits and `*_tracked_dirty`
status excluding submodules, plus recursive `*_submodule_status` and
`*_submodule_tracked_dirty` maps. Empty patch lists identify initialized clean
dependencies; nonempty lists identify tracked dependency patches. Untracked build
outputs are excluded. Existing evidence is not rewritten by this metadata change.

## Live SegWit and Legacy payments

```sh
python testing/pqsb/test_regtest_flow.py --companion ../pqsb \
  --consensus-verifier ../pqsb/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --core-bin /absolute/path/to/bitcoin-32.1/bin \
  --construction segwit-pins --output /absolute/path/to/fresh-segwit-evidence
```

This generates a fresh v2 wallet through the real seed/provenance/PIN flow,
exports public receive/change vaults, funds one, discovers its balance, and uses
the actual web form to prepare a payment. Browser canvas pixels provide BBQr P
frames to Q. Q reviews every output and performs native search/signing before
fresh-PIN durable commit. Native LCD pixels become camera video for Chrome's
`getUserMedia` path, importing J, signed P and final T without QR re-encoding.
Returned P/T must agree and independently pass consensus verification.

The test rejects modified outputs and a new spending intent for the same vault,
checks exact result re-export, and exercises mining, balances, reorgs and SQLite
restart. SegWit must pass ordinary mempool policy. This live menu workflow creates
v2 wallets only. Historical v1 compatibility is covered by `test_derivation.py`,
`test_versions.py` and the native vector suite; the current menu does not enroll v1.

For Legacy use a fresh output directory and both `--construction legacy` and
`--legacy-nonstandard`. That starts a distinct permissive regtest node. Legacy
still fails ordinary mempool policy because of its OP_CODESEPARATOR use; the
explicit test miner submits raw transactions through `generateblock`, which
still enforces consensus. This is not ordinary relay or automatic app broadcast.
No predicate is weakened. `--search-timeout` bounds stochastic native search.

## Seed-only discovery

See [RECOVERY.md](RECOVERY.md). The recovery test creates device A, funds later
receive/change indexes and another account/profile, then restores only the public
fixture mnemonic/passphrase on device B with a different UID and empty journal.
It discovers the supported finite range with a fresh companion and checks exact
UTXO coordinates. B must reject spending without trusted original authority.
Public backups, A's account IDs and A's database are not recovery inputs.

## Ordinary Bitcoin regression

```sh
python testing/pqsb/test_ordinary_regtest.py --firmware . --companion ../pqsb \
  --simulator-binary "$COLDCARD_SIM_BINARY" \
  --core-bin /absolute/path/to/bitcoin-32.1/bin \
  --verifier ../pqsb/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --output /absolute/path/to/fresh-ordinary-evidence
```

This obtains a public xpub from Q, funds its reconstructed ordinary P2WPKH script,
approves and signs a standard PSBT on Q, then independently verifies that a host
mutation of its signed output fails consensus verification, and checks
standard Core mempool acceptance and mining. Host keys exist only in the
disposable ordinary faucet wallet; no PQSB secret is exported.

## Existing BIP39/passphrase suite

`upstream_wallet.py` runs the unchanged upstream `test_bip39pw.py` vectors and
basic passphrase cases (29 tests) in a separate disposable Q. The pinned SDK is
still called `ckcc`, while this upstream suite also imports `ckcc_protocol`; the
runner aliases the same module objects. It loads an explicitly selected secp256k1
library before upstream conftest's Intel-macOS fallback path. These are test
environment adapters, not modified assertions or device behavior.

Create a separate Python environment and, from the firmware root, install
`testing/pqsb/upstream-requirements.txt`. After the existing libngu dependency
setup, `make -C external/libngu/libs/secp256k1 -j4` builds the pinned shared
library. Select its `.libs/libsecp256k1.dylib` on macOS or corresponding `.so`
on Linux:

```sh
python testing/pqsb/upstream_wallet.py --firmware . \
  --simulator-binary "$COLDCARD_SIM_BINARY" \
  --sim-python /absolute/path/to/simulator-python \
  --pytest-python /absolute/path/to/upstream-test-python \
  --secp-library /absolute/path/to/pinned/libsecp256k1.dylib \
  --output /absolute/path/to/fresh-upstream-evidence
```

The setup client is closed before pytest obtains its sole connection. The runner
retains JUnit, simulator and pytest logs plus commit/binary hashes. These tests
use public fixture mnemonics, not a real user's seed.

The isolated Core helper bounds CLI RPCs (30 seconds), startup (30 seconds),
stop RPC (2 seconds), process shutdown (15 seconds), and final kill wait
(5 seconds). Exceptions close its RPC connection and process log. Run
`python testing/pqsb/test_recovery_support.py` for unsupported-v1 admission and
hung-RPC/ignored-termination cleanup regressions without a Bitcoin node.
