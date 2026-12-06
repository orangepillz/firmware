# Development artifact checklist

Use this checklist for each delivery. Artifact hashes are generated from the
actual build and recorded in its accompanying external manifest; the repository
template is not a completed artifact record.

## Concrete gaps to close

- Select the exact merged, reviewed source commit. A branch name, older primary
  checkout, or matching version string does not establish that the intended
  source was built. Record the compatible companion commit separately.
- Intermediate simulator SHA/test results do not identify a final Q ELF/BIN/DFU.
  Bind each final acceptance result to the actual source and binary used.
- `make` can reuse stale generated/build outputs. Use a fresh dedicated checkout
  and preserve command/configuration logs; version strings alone identify neither
  source nor DEBUG_BUILD. Explicitly record `DEBUG_BUILD=0` and RNG code-check.
- `signit check` does not fail its process when a signature is wrong. Its DFU
  parser also selects the first image; that alone does not establish a
  firmware-only package. Independently verify signature, Q1/key0 metadata, exact
  file length, single target/element/address, wrapper CRC and DFU/BIN equality.
- A valid signature does not prove the signed file came from the just-built
  unsigned parts. Compare against `firmware0.bin` and `firmware1.bin` as below.
- Dependency gitlinks alone omit approved dirty setup patches. Retain their
  content hashes and compiler/package versions. Signing timestamps and generated
  metadata prevent promising bit-identical signed rebuilds.

## Produce the files

Use [artifact-reproduction.md](artifact-reproduction.md) for environment/setup.
From the final checkout's `stm32`, with the pinned toolchain and environment:

```sh
make -f Q1-Makefile DEBUG_BUILD=0 all
make -f Q1-Makefile DEBUG_BUILD=0 rng-code-check
make -f Q1-Makefile DEBUG_BUILD=0 firmware-signed.dfu
signit check firmware-signed.bin > signit-check-bin.txt
signit check firmware-signed.dfu > signit-check-dfu.txt
```

Require key0, Q1-only compatibility and `ECDSA Signature: CORRECT` in both logs.
The artifact is signed by a public development key, vendor-unsigned, and not a
release. Do not invoke hardware upgrade, factory, bootloader or release targets.

## Independent verification (read-only)

Run the supplied independent verifier, replacing the path and version
placeholders with the final reviewed checkout and its intended Q1-Makefile
version. It uses only `ecdsa==0.19.1`, stdlib and the public key; it never imports
or executes `signit`, reads a private key, signs, builds, or connects to hardware.

```sh
python /absolute/path/to/verify_dev_artifact.py \
  --bin /absolute/path/to/final-firmware/stm32/firmware-signed.bin \
  --dfu /absolute/path/to/final-firmware/stm32/firmware-signed.dfu \
  --public-key /absolute/path/to/final-firmware/stm32/keys/00.pubkey.pem \
  --expected-version 'REPLACE_WITH_REVIEWED_VERSION' \
  --build-dir /absolute/path/to/final-firmware/stm32/l-port/build-COLDCARD_Q1 \
  > independent-artifact-verification.json
```

Require exit status zero and `matches_unsigned_build: true`. On any mismatch the
script exits nonzero. It pins the known development-key0 **public PEM** hash
`b307f95ab9738bb2394d02e0f42b3577f1ef6c84e27711a3e265736e1095a123`, independently
checked against the unchanged baseline commit; this is not an unbuilt firmware
hash. It rejects an unexpected version, high-water/reserved metadata, additional
DFU images/trailing data or a different flash destination. It intentionally
accepts only this reviewed Q firmware packaging format. A future format change
requires review, not bypassing these checks.

## Evidence handoff

Generate a delivery manifest from the template with actual source/dependency/tool records, build
logs, independent report SHA256, inspected signature fields, actual artifact
paths/lengths/hashes, and separately scoped test evidence. Keep intermediate
failed/incomplete GUI runs marked accordingly. Verify copied delivery artifacts
again or compare their SHA256 with the inspected originals. The verifier checks
file integrity and development signing, not source reproducibility, code safety,
physical durability, vendor approval or completion of acceptance tests.

Verifier self-check used only the retained unchanged baseline: positive signature
and DFU, positive supplied unsigned-part comparison, and eight negative cases
(body/signature corruption, CRC, flash address, appended data, wrong expected
version, substituted public-key bytes, mismatched unsigned body). The accompanying
`baseline-verifier-selfcheck.json` is explicitly baseline-only; it is not final
PQSB artifact evidence.
