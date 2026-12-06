# Q development artifact reproduction

Each development artifact delivery must include a separately generated manifest
identifying its reviewed source pair, actual files, hashes and retained build
logs. The repository
[manifest template](artifact-manifest.template.json) is intentionally pending;
it is not a completed artifact or evidence that firmware was built. Baseline
hashes in [baseline.md](baseline.md) belong to the unchanged foundation firmware,
not to the finished PQSB implementation.

The intended deliverable is Q (`COLDCARD_Q1`) firmware signed with the repository's
public **development key 0**. It is **vendor-unsigned**, not a Coinkite release,
not production-key-signed, and not a factory/bootloader image. `DEBUG_BUILD=0`
disables the debug build; it does not turn development signing into vendor
approval. These instructions build and inspect files only. They contain no
hardware flash, USB upgrade, bootloader installation, or release-publication step.

## Source and dependency preparation

Use a fresh, dedicated checkout of the final reviewed firmware commit, with no
other build or simulator using its output directories. Record the actual fork URL,
full commit, clean/dirty status and reviewed PRs before building. Independently
record the compatible companion commit and protocol/vector file hashes. Do not
infer a compatible pair from a branch name or from this document's location.

From that firmware checkout, initialize the required gitlinks without updating
them to branch tips:

```sh
git submodule update --init external/micropython external/libngu external/mpy-qr external/ckcc-protocol
git submodule status --recursive
```

The existing Q `setup` target initializes MicroPython's `lib/stm32lib`, runs
libngu's `min-one-time` dependency setup, builds mpy-cross and makes board links.
Setup may apply the repository's existing dependency patches. Record nested
checkout commits, dirty states and patch hashes before and after setup; do not
silently reset patches or report patched dependencies as pristine. Unrelated GPU
and bootloader submodules are not required by this firmware-only procedure.

## Verified baseline toolchain recipe

This recipe follows the recorded successful native Q baseline in
[baseline.md](baseline.md), rather than claiming a new toolchain qualification.
It used ARM GNU Toolchain **15.3.Rel2**, GCC **15.3.1 20260627**, macOS ARM64 package
SHA256 `779972fa545f738bfbba2ff0ae44d5ad7510b00cfb414702974844ba625412f3`.
Record the actual compiler binary/package hashes in the final manifest. Do not
substitute the incompatible devkitARM hard-float multilib reported in the baseline.

Create an isolated host environment from the firmware checkout:

```sh
python3.11 -m venv ../.venv-build
. ../.venv-build/bin/activate
python -m pip install click==8.3.1 ecdsa==0.19.1 namedlist==1.8 pyusb==1.3.1 six==1.17.0 wheel==0.45.1
python -m pip install --no-build-isolation --no-deps -e cli
```

Select the extracted toolchain; the path below is a placeholder to replace:

```sh
PQSB_ARM_BIN=/absolute/path/to/arm-gnu-15.3/Payload/bin
export PATH="$PQSB_ARM_BIN:$PATH"
arm-none-eabi-gcc --version
arm-none-eabi-gcc -print-multi-lib
```

On the recorded Apple Clang host, mpy-cross needs the existing upstream warning
compatibility flags. These are host build flags, not relaxed firmware checks:

```sh
MPY_CFLAGS='-Wno-unused-but-set-variable -Wno-array-bounds -Wno-error=unknown-warning-option -Wno-error=deprecated-non-prototype -Wno-error=bitwise-instead-of-logical -Wno-unterminated-string-initialization -Wno-gnu-folding-constant'
make -C external/micropython/mpy-cross CFLAGS_EXTRA="$MPY_CFLAGS"
cd stm32
CFLAGS_EXTRA="$MPY_CFLAGS" make -f Q1-Makefile setup
```

Compile Q with the ARM warning compatibility settings as an **environment**
variable so the board Makefile can append its required configuration:

```sh
export CFLAGS_EXTRA='-Wno-error=dangling-pointer -Wno-error=enum-int-mismatch'
make -f Q1-Makefile DEBUG_BUILD=0 all
make -f Q1-Makefile DEBUG_BUILD=0 rng-code-check
arm-none-eabi-size l-port/build-COLDCARD_Q1/firmware.elf
```

Retain complete output and exit statuses, the ELF/map, generated configuration,
and actual commands. Do not reuse a previous compiler's build directory. A fresh
checkout avoids destructive cleanup of another task's artifacts. Link-time
text/data/bss sizes are not runtime or peak heap measurements.

## Development signing and inspection

Still in `firmware/stm32`, with the build environment active:

```sh
make -f Q1-Makefile DEBUG_BUILD=0 firmware-signed.dfu
signit check firmware-signed.bin > signit-check-bin.txt
signit check firmware-signed.dfu > signit-check-dfu.txt
cat signit-check-bin.txt
cat signit-check-dfu.txt
shasum -a 256 firmware-signed.bin firmware-signed.dfu l-port/build-COLDCARD_Q1/firmware.elf
wc -c firmware-signed.bin firmware-signed.dfu
```

The target uses `signit sign -b l-port/build-COLDCARD_Q1 -m q1` with the version
from `Q1-Makefile`; `signit`'s default `--pubkey-num` is **0**. DFU packaging uses
firmware address `0x08020000`. It does not include a bootloader.

**Inspect both check logs:** `pubkey_num` must be 0, `hw_compat` must identify Q1,
and `ECDSA Signature` must say `CORRECT`. Also record the actual version,
timestamp and length. `cli/signit.py` currently prints an invalid-signature
result without setting a failure exit status; command success alone is not
verification. Its key lookup is relative to the current `stm32/keys` directory.
If any field differs from the intended artifact, stop artifact qualification.

Signing embeds the current timestamp, and generated build metadata may vary.
Recorded SHA256 values identify the delivered files; these commands do not
promise bit-identical signed rebuilds. Preserve source and unsigned build inputs
for comparison. Do not use production-key, RC, release, factory-image or flashing
targets for this development artifact.

Run the independent signature/DFU/unsigned-build verifier in
[artifact-checklist.md](artifact-checklist.md). Its nonzero failure
status and payload comparisons close gaps in `signit check` alone.

Copy the inspected files, logs and manifest to a newly named artifact directory.
The final handoff must give the actual absolute artifact paths and SHA256 values,
not the unchanged baseline values or an intermediate simulator hash. Final build
and signing are established only by the completed external delivery manifest,
not by the pending repository template.

## Validation records required for handoff

Keep source-bound results separate: host tests, native cryptography/consensus,
loaded Q UI at 512 KiB, isolated live regtest, ordinary Bitcoin regression,
seed-only discovery, and mainnet-format offline GUI checks. Record the binary
hash actually used by each test, commands, exit status and evidence-file hashes.
An earlier passing binary does not establish a later build passed. Physical Q
execution, scanner optics, real SE behavior and power-fault persistence remain
unmeasured unless separately performed and documented.

The `testing/pqsb/test_mainnet_flow.py` acceptance harness and retained completed
mainnet-format measurements are described in
[delivery-workflows.md](delivery-workflows.md). A running search, progress file,
or interrupted test is not completed acceptance evidence.
