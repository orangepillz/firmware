# Native feasibility evidence

This research probe establishes a small, executable native implementation path
for the first SegWit filter. It does **not** establish complete signing latency,
Legacy search feasibility, durable recovery, or production enablement. It uses
only the public deterministic fixtures from the pinned reference harness.

## Implemented scope

`testing/pqsb/native/` contains independently authored 8×32-bit modular arithmetic
and the exact short-signature length predicate. A bounded step completes two
BIP143 SHA256d digests, varies locktime within a fixed range and scans a public
scalar pool for one gate. Each step accepts at most 64 nonces, performs no I/O or
allocation, and retains an in-memory cursor. SHA256 uses the existing pinned CC0
cifra dependency. There is no copied PQSB implementation source.

The optional `_pqsb_probe` module accepts no seed, scalar, prefix, wallet or
transaction input. Its data are compiled-in public fixtures. Build it only with
`PQSB_FEASIBILITY=1`; normal firmware contains no probe symbols. It is not a
host delegation interface, and a real worker's scalar pool or prefix state must
never leave Q. Public fixture randomness is unrelated to the deterministic
BIP39 production derivation required by the amendment; that specification and
its interoperability vectors remain separate work.

## Validation and measurements

Measured on macOS ARM64 on 2026-12-05, using the pinned Coldcard base plus this
probe. Host compiler: Apple Clang 21.0.0. Q link: ARM GNU 15.3.Rel2, GCC 15.3.1,
`DEBUG_BUILD=0`, with the documented GCC compatibility flags. No physical Q was
connected, flashed or measured.

| Check | Observed result | Limit |
| --- | --- | --- |
| Host native suite | 8 tests passed, including 17,232 predicate comparisons | Test-fixture inputs only |
| Predicate boundaries | Exact lengths 30–59, both signs, modular reduction, invalid scalars/lengths | Full EC zero-key exclusions are not implemented |
| Bounded worker | Split 17+47 equals 64, zero/invalid budgets, exhaustion, min/max pool, explicit clearing | In-memory resume only |
| Generated fixture | Committed header exactly matches pinned reference generator | Never fund these keys |
| Simulator native bridge | `probe_smoke.py` passed through Coldcard MicroPython | No approval UI or scanner exercised |
| Host optimized library | 640,000 first-filter nonces / 1.798676 s = 355,817/s; max batch 1.399 ms | Host timing includes scheduling noise; not Q |
| Simulator debug build | 640,000 nonces / summed batch time 10.506279 s; max batch 1.225 ms | About 60,916/s; excludes loop overhead, not Q |
| Probe Q link | text 1,182,804; data 188; bss 30,540 bytes | Static sections, not peak RAM |
| Unchanged Q link | text 1,175,200; data 188; bss 27,484 bytes | Same toolchain/base |
| Incremental Q sections | +7,604 text; +0 data; +3,056 bss bytes | Includes bridge and public fixture arrays |
| Native worker state | 3,048 bytes Cortex-M4; 3,064 bytes host | Excludes call stack/runtime |
| Standalone Cortex-M4 objects | 3,140 text bytes with devkitARM 14.2.0 | Unlinked objects, includes existing cifra code |
| Compiler stack report | Largest individual static frame 152 bytes | Not whole-call-chain or interrupt high-water mark |
| Default builds | Normal Q rebuild/RNG checks pass; no `pqsb_probe_module` or `prototype_step` symbols | Probe remains opt-in |

The probe Q ELF SHA256 is
`6ab09629133980b8f647d2089b504b80cfda96eb71781da9eca25b2b0d26272d`.
This is a local research ELF, not the requested completed PQSB firmware release.
It is retained outside the source checkout in `probe-q-arm15-build/`.
The baseline development-signed artifact remains described in [baseline.md](baseline.md).

## Reproduce

See [native probe instructions](../../testing/pqsb/native/README.md) for dependency
pins and clean-build requirements. From the firmware root:

```sh
testing/pqsb/native/build.sh --arm
python3 testing/pqsb/native/test_native.py --reference ../pqsb-reference --benchmark
python3 testing/pqsb/native/generate_fixture.py --reference ../pqsb-reference --check
# After a clean opt-in simulator build:
unix/coldcard-mpy testing/pqsb/native/probe_smoke.py
unix/coldcard-mpy testing/pqsb/native/probe_benchmark.py 10000
# After moving aside the ordinary Q build directory and selecting ARM GNU tools:
(cd stm32 && make -f Q1-Makefile DEBUG_BUILD=0 PQSB_FEASIBILITY=1 all)
```

Do not mix objects from normal/probe builds or different toolchains. The benchmark
defaults to 1,000 batches and caps an explicit request at 10,000. It sums short
batch tick differences, avoiding one long wrapping clock interval. It is a
standalone research run, not a responsive signing UX. Physical execution needs
separate authorization; no flashing command is part of these instructions.

## Remaining implementation path and gates

The probe has a linear pool scan. A production engine needs a separately reviewed
prefix filter/sorted lookup, remaining gates, assignment and pin/cutoff checks,
zero-point exclusions, ordinary cosigning, final assembly, cleanup and appropriate
side-channel handling. Legacy subset trials are a different workload; the
upstream generic context has substantial memory cost, so mode-specific bounded
storage must be designed and measured before claiming target fit.

Default expected work is about 2^31.79 trials for SegWit 80 and 2^28.71 for Legacy
124. Dividing these by the host first-filter rate is not a complete signing-time
measurement or a Q estimate. No security parameter has been reduced.

Deterministic key recovery does not recover prior disclosures. The authoritative
protocol and durable journal policy must address stale restores, independent
devices and withheld signed transactions before production signing can be enabled.
The proposed raw journal also needs its precise programming, bootloader and
power-loss contract validated. These gates are explicit in
[security-architecture.md](security-architecture.md), and remain unsatisfied.
