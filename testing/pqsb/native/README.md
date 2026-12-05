# Native PQSB feasibility probe

This is independently authored research code using **public deterministic test
fixtures**. It is not a signer, a production secret API, or a wallet feature.
Never fund any fixture keys. No PQSB implementation source is copied here.

The C core implements 8×32-bit modular arithmetic for
`d = 2(z0 - z1) mod secp256k1_order` and tests both signs of a scalar against the
exact short-signature length interval. A bounded worker completes two SHA256d
BIP143 preimages and scans a fixed public pool for **one SegWit gate**.
SHA256 comes from Coldcard's CC0 cifra dependency at
`90f763141b7930609f1888e118064df4e836ecc8`; the build checks that pin and rejects
tracked modifications. Existing dependency license notices remain applicable.

## Host and Cortex-M4 checks

From the firmware root:

```sh
git submodule update --init external/libngu
git -C external/libngu submodule update --init libs/cifra
testing/pqsb/native/build.sh
python3 testing/pqsb/native/test_native.py --reference ../pqsb-reference
python3 testing/pqsb/native/test_native.py --reference ../pqsb-reference --benchmark
# Optional: requires arm-none-eabi-gcc and arm-none-eabi-size
testing/pqsb/native/build.sh --arm
```

The host builder supports macOS `.dylib` and Linux `.so`. Python requires 3.12+
and the external reference checkout pinned by `tools/pqsb/reference.py`.
The focused CI needs only libngu/cifra initialization, not all recursive
firmware dependencies. The standard library test script needs no pip packages.

Tests cover 17,232 exact-interval/random/modular differential cases; invalid
lengths/scalars; minimum/maximum/invalid pool counts; batch bounds and unchanged
state on rejected steps; cursor exhaustion; split/resume; stopping between
batches; explicit clear; and SHA256d first-gate hit counts against the pinned
reference. The maximum pool fixture is separate from the normal 79-entry
fixture. Tests do not open production vault files or accept secret inputs.

`--benchmark` records host first-gate throughput in
`build/host-measurement.json`. An initial macOS ARM64 run processed 640,000
nonces in 1.758 s (364,013/s), with a maximum observed 64-nonce batch of 0.286 ms.
Those values are **host measurements**, not Q throughput. This implementation
uses a linear pool scan and portable SHA256, without the reference's prefix
filter or sorted lookup.

With devkitARM GCC 14.2.0 `-Os -mcpu=cortex-m4 -mthumb`, the unlinked core
objects total 3,140 bytes of text: predicate/worker 1,292, cifra SHA256 1,212,
blockwise helpers 636. State is 3,048 bytes on ARM (3,064 on the 64-bit host).
The largest individual compiler-reported stack frame is 152 bytes. This is not
whole-call-chain peak stack usage. These object figures exclude the optional
MicroPython bridge and public fixture arrays, and are not final Q flash usage.
Use the actual firmware link map for that measurement.

## Optional MicroPython bridge

`micropython.mk` includes the bridge only with `PQSB_FEASIBILITY=1`. It is
excluded by default. The parent build discovers it through
`external/c-modules/pqsb-probe`. The bridge links against the existing libngu
cifra implementation; it does not add a duplicate SHA256 library.

The `_pqsb_probe` interface is deliberately restricted:

- `init()` resets the worker using compiled-in public fixture data.
- `step(count)` accepts 0–64 and returns `(cursor, first_gate_hits)`.
- `clear()` clears the worker and requires initialization again.
- `info()` returns `('PUBLIC_TEST_ONLY', state_bytes, 64, 79, 56)`.

There is no scalar/prefix import or export interface. The module never touches
seed, wallet, secure-element, network, filesystem, or disclosure state.
`probe_smoke.py` checks this interface in an opt-in simulator build:

```sh
# Apply the platform's existing build prerequisites and CFLAGS first.
(cd unix && make PQSB_FEASIBILITY=1)
unix/coldcard-mpy testing/pqsb/native/probe_smoke.py
# For an opt-in Q compilation (do not flash automatically):
(cd stm32 && make -f Q1-Makefile PQSB_FEASIBILITY=1)
```

Use separate clean build directories for ordinary and probe builds: switching a
Make variable alone does not reliably invalidate every object or generated
module-registration file. Confirm `_pqsb_probe` is absent from ordinary builds.

The committed `public_fixture.h` is generated from the pinned reference with
explicitly nonproduction randomness. Verify it with:

```sh
python3 testing/pqsb/native/generate_fixture.py --reference ../pqsb-reference --check
```

Regeneration requires the explicit `--write` option and review of the change.
The test suite also checks the exact generated header.

## Limits

A first-gate hit is not a spend. This probe omits other gates, pin arrangement
checks, zero-key exclusions, EC point generation, ordinary cosigning, witness
assembly, and Legacy subset search. Host throughput cannot establish full
signing time or justify reducing security parameters.

Cancellation and resumption operate only between batches in memory. There is no
power-loss checkpoint, one-time disclosure reservation, restoration guarantee,
or transaction authorization. The scalar arithmetic is not constant time and
local stack values are not comprehensively scrubbed. Real worker state would
be secret-bearing and must never cross the device boundary. Physical Q
throughput, responsiveness, stack high-water mark and power-loss behavior remain
unmeasured until separately tested; successful cross compilation is not a
hardware test.
