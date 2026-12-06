# Native Q seed-only recovery acceptance

`recovery.py` runs fresh native Q simulator processes, an isolated regtest Core
node, and a fresh companion database. `recovery_support.IsolatedCore` is also used
by the live-payment harness. Both helpers are self-contained in `testing/pqsb`.

A creates the deliberately public fixture through the ordinary new-wallet approval,
provenance prompt and fresh PIN path, with only its hardware entropy source replaced
for the test. B uses the actual mnemonic-entry UI and passphrase calculation. Their
simulated hardware UIDs differ and are checked against the device coordinator.
No A metadata, journal, wallet IDs or checkpoint is passed to B. Host comparisons
remain separate from device inputs.

A sequentially allocates exactly 16 permanent records and funds four destinations:
SegWit profile 64 account 0 receive 7 and change 3; SegWit profile 64 account 1
receive 2; Legacy profile 92 account 0 receive 0. B enumerates accounts 0..7, all
13 profiles, both roles and indexes 0..15 through the real discovery UI and microSD
path. The companion streams the resulting 3,328 public records into 104 wallets,
uses its production bulk-scan API, and must match every funded script/outpoint.
Each companion sweep PSBT must be refused by B because trusted authority history
is missing, and B's journal must remain erased. Wrong passphrase, empty-gap/range
expansion, cancellation and fresh seed-only restart are also required assertions.

## Running the complete check

Use a Python environment with the simulator's `ckcc` dependencies and the companion
dependencies. Build the native binary from the same firmware checkout supplied to
`--firmware`. From the firmware repository:

```sh
COLDCARD_SIM_BINARY=/absolute/path/to/coldcard-mpy-pqsb-frozen \
COLDCARD_SIM_HEAP=512k /absolute/path/to/venv/bin/python testing/pqsb/recovery.py \
  --firmware . --companion /absolute/path/to/PQSB \
  --core-bin /absolute/path/to/bitcoin-core/bin \
  --output /absolute/path/to/new-recovery-output --legacy-nonstandard
```

The output directory must not already exist. Each Q process uses fresh segregated
storage. Full sweep has an explicit 7,200-second bound and USB status polling at
most every five seconds. `--per-wallet-scan` selects the individual-scanner diagnostic
path instead of the production bulk API; ownership and signing assertions remain
the same.

**An evidence file's existence is not success. Require**
`evidence.json["status"] == "passed-core-recovery-flow"` **and process exit 0.**
Running and failed states also produce that file. Evidence records firmware and
companion commits, tracked-source dirtiness separately from submodule state, binary
and harness/helper hashes, source hashes, progress stages and exact results. New
runs also record the selected heap and tracked patch lists for every initialized
submodule, separate from recursive submodule HEAD status. The
executed harness/helper sources are preserved alongside it.

Historical pre-reset evidence (not qualification of the current protocol):
the recorded clean-review run used firmware
`f21899459f136a9d0c92080d47584edcb4cf8d55`, companion
`231da9b2cb6cddd6758ebaaa55d996743cf0c9f0`, and native binary SHA256
`3a31ad5d4fa67fc98a70034cb7bd1b2d44c7b7688d1e68f6ad20ed3e3adc8b06`.
It passed in 938.229 seconds at 512 KiB: 35,378,528 bytes exported/read back,
3,328 vaults and 104 wallets recovered, all four funded matches, and all four
missing-authority signing denials. Bulk scan took 28.107 seconds, fetching 106
block bodies with 10,918 cache hits. Timings are host simulator measurements.

Secure-element/flash models, injected scanner bytes and native LCD/mnemonic UI
are not physical-device or camera-optics evidence. The mixed Legacy fixture uses
an explicit nonstandard isolated regtest node. This check does not broadcast to
mainnet or establish standard Legacy relay. Finite discovery leaves coverage
outside the enumerated ranges unknown.

## Public vectors and offline mainnet

All fixture secrets are deliberately public. The sole-v1 driver checks 26 exact
network/construction/profile cases against the companion fixture hashes.
`prepare_vectors.py` accepts no user mnemonic or key and writes to a new directory:

```sh
python testing/pqsb/prepare_vectors.py --companion /path/to/PQSB --output /path/to/new-vectors
python testing/pqsb/test_discovery.py --companion /path/to/PQSB --firmware . --simulator /path/to/coldcard-mpy-pqsb-frozen
```

The driver builds its temporary bundle, checks secret/public bytes, network and
passphrase separation, strict bounded JSON, cancellation, root cleanup and
64-vault streaming import under native 512 KiB. Mainnet cases are offline; they
make no broadcast claim. `--sweep` additionally exercises all 3,328 exports with
modeled UI/grant/SD interfaces, separate from loaded-Q recovery acceptance.
