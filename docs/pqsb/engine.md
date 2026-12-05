# Q native PQSB engine and signing lifecycle

F4 implements device-side CPU search for both supported constructions. It is an internal signing API, not a host solver protocol or a claim of production hardware validation. The companion remains watch-only: it supplies public PSBT requests, funding transactions, and coordinates. It never receives derived scalars, auxiliary secrets, a cosigner private key, or an unfinished solver job. No interface accepts host candidate assignments as authorization.

## Supported constructions and parameters

Both mainnet and regtest coordinates are supported; other networks are rejected. Exact derivation and wire contracts remain defined by the companion's `docs/coldcard-protocol` documents. The authoritative firmware parameter tables are in `shared/pqsb_derive.py`.

| Construction | Profile identifiers | Parameter meaning |
| --- | --- | --- |
| SegWit-pins | 64, 72, 80, 87, 88, 95 | Per-gate DER byte limits `D`, shared scalar count `n`, and pinned-prefix count `k`. There are `h = len(D)` gates; assignment must use distinct scalar entries and consume the pins, with arrangement cutoff `(h-k)!`. |
| Legacy | 92, 100, 108, 116, 124, 132, 140 | Four DER byte limits, three dummy-subset sizes, total auxiliary count `K`, and four scalar-vector lengths. Subsets must be disjoint; deletion follows opcode-aware Legacy FindAndDelete semantics. |

Profile identifiers are protocol labels, not measured device runtimes or independently established security strengths. All profiles have script/digest differential coverage (26 network/profile cases). Full fresh searches have been exercised for SegWit64 and Legacy92; this does not establish practical runtime for every stronger profile.

## Admission and review

`shared/pqsb_psbt.py` parses PSBTv0 with canonical CompactSize encodings, bounded lengths, duplicate-key rejection, and trailing-data checks. Its generic codec caps binary data at 512,000 bytes, records at 1,024, keys at 1,024 bytes, and input/output counts at 256. Signing admission is narrower: at most **32,768 bytes**, exactly one input, exactly one ordinary recipient, and optionally one PQSB change output. Scripts are capped at 10,000 bytes. Unknown unrelated PSBT records survive serialization and participate in request binding; unknown or misplaced PQSB fields and unsupported standard signing fields are rejected.

Admission requires version 2, SIGHASH_ALL, the normative initial nonce values, exact PQSB metadata, and a matching canonical request hash. The device reconstructs the input script from the active BIP39-derived material and authenticated local journal coordinates. It hashes the complete supplied funding transaction and checks the prevout, amount, and funding script. SegWit additionally checks witness UTXO and witnessScript; Legacy uses the complete bare-script funding transaction. This proves consistency of supplied funding data, not chain inclusion or current unspent status.

Ordinary recipients are recognized P2PKH, P2SH, P2WPKH, P2WSH, or P2TR scripts. Change must be a distinct, unused, enrolled change-role coordinate in the same wallet, and its exact script is reconstructed locally. Zero outputs, negative fees, input-vault reuse as a recipient, and unrecognized recipient scripts fail admission. Review exposes network, construction/profile, wallet identity, input amount/outpoint, every output and fee, plus the one-time/replacement restriction. The approval binding covers the exact admitted request.

## Native operation API

`_pqsb_engine.reserve()` allocates an empty opaque operation before request validation; secret inputs enter only after approval. A reusable 10 KiB public script buffer is also reserved before material derivation to avoid requesting a large contiguous arena after derivation has fragmented the heap. `op.begin(pqsb_crypto.native_parameters(material, tx, amount, layout))` validates and deep-copies its inputs. The caller then closes material and drops temporary parameters. `_pqsb_engine.begin(params)` is the convenience form. The native module is included for Q and the Unix test build, not other hardware boards.

The arena is 52,016 bytes in the tested 64-bit host build, with a compile-time 65,536-byte upper bound. It is heap allocated, not a stack array. It owns script, output serialization, scalar buffers, outpoint and metadata; no Python buffer is borrowed after initialization. Native caps independently limit scripts to 10,000 bytes and serialized outputs to 32,768 bytes.

`op.step(budget)` accepts 1 through 64 work units and returns status (`running`, `done`, or `exhausted`), nonce, component and subset rank. A unit is a streamed message update of at most 64 bytes plus fixed final hash work, a suffix digest, a scan of at most 88 fixed-width scalars, or a bounded traversal node. Legacy component setup sorts at most 230 public offsets. Core stepping does not allocate; the MicroPython progress dictionary does. These source bounds permit yielding between calls but do not establish a physical Q latency deadline.

SegWit keeps complete candidate sets and resumable assignment/arrangement traversals. Legacy streams actual deleted-script preimages with adjusted CompactSize lengths and uses 64-bit subset ranks, including counts above 2^32. There is no candidate truncation. Exhausting a later Legacy component advances to the next authorized nonce.

`op.result()` returns internal claim fields `locktime`, `sequence`, `picks`, `subsets`, and `digests`, then scrubs and closes the operation. These are not transport output. `op.clear()` is idempotent; the finalizer also clears. Failed initialization, invalid stepping, cancellation, and exhaustion close and wipe the operation. Closed operations cannot restart. Native helpers provide gate construction, strict DER signature verification, dummy-key recovery, and cosigning using the existing pinned secp256k1 context; SHA-256 uses pinned cifra.

## Nonce policy and independent completion

Transaction version, input outpoint, output amounts, and output scripts remain immutable. Search starts at locktime 500,000,000 and sequence `0x80000000`. It increments locktime through 1,036,870,911 before incrementing sequence, then resets locktime to its minimum. Sequence ends at `0xfffffffd`; exhaustion is explicit. There are `2^60 - 2^30` authorized transaction nonce pairs. Sequence changes rebuild dependent SHA contexts. The wire protocol and derivation version remain 1; Bitcoin transaction version is 2.

On a hit, `shared/pqsb_signer.py` rechecks active wallet identity, network, policy and journal epoch, revalidates the entire request, and derives material again. `shared/pqsb_crypto.py` recomputes digests, predicates and final keys, validates assignments/pins or disjoint dummy subsets, verifies all four gate ECDSA relationships, cosigns, and assembles the final transaction. The PSBT finalizer independently enforces that only authorized locktime/sequence fields changed. Engine state and material are cleared and heavy references released before journal preparation.

## Durable authorization and change reservation

A found transaction is not yet exportable. The prepared journal transition atomically records the input's exact request binding and finalized PSBT as disclosed state **1**. If present, the same transition reserves its change vault as state **2**, bound to that originating request. A state-2 vault can subsequently be spent but cannot be selected again as fresh change. State **0** remains unused. This prevents two authorized transactions from reusing the same change vault.

The coordinator freezes the prepared intent before a fresh ordinary PIN login, verifies a strictly newer authenticated hardware epoch, and commits the exact intent to the separate authenticated journal. Export reads only an authenticated committed state-1 result. Re-export returns the same stored bytes; it does not authorize a replacement. PIN failure, cancellation, storage failure, stale/missing journal history, or a context switch must not disclose prepared bytes. Restoring keys alone does not restore signing authority. A lost ledger remains fail-closed; chain state is not evidence of no previous disclosure. The native engine does not weaken or replace these authority rules.

To bound memory, a frozen predecessor retains only the original authenticated header, payload and MAC in `Snapshot.sealed`. Freeze checks every omitted FF padding byte and the physical commit marker before login; authentication of the frozen predecessor requires no post-login flash read. A prepared intent uses the separate `PQSBINT1` MAC-covered header domain, so adding journal padding/marker cannot turn it into a valid `PQSBJNL1` predecessor. Native `commit_compact(slot, sealed)` accepts only the journal domain and canonical header/length, then synthesizes FF padding and the marker one aligned eight-byte program unit at a time. It preserves target erase verification, body verification before marker, marker-last programming and complete physical readback without a second 64 KiB heap image. Native structural validation does not authenticate the MAC; the coordinator retains that responsibility. This changes RAM representation, not the canonical on-flash format or its hardware durability assumptions.

The current Signer API does not itself provide a transport or broadcast function. PSBT and final-transaction export consume committed journal content. UI/BBQr callers must preserve this ordering rather than exposing internal completion values.

## Evidence, memory, and remaining hardware work

Host tests compile the actual C core with a test-only adapter and pinned cifra. Coverage includes all profile digest templates, Legacy deletion/subset hashing, modular boundaries and both signs, final-key exclusions, rank arithmetic above 2^32, exhaustive small assignment comparisons, deep-copy behavior, split-step equivalence, nonce rollover/exhaustion and scrubbing. Actual fresh searches for SegWit64 (nonce 267,903) and Legacy92 (nonce 257,374) produced independently assembled transactions accepted by libbitcoinconsensus. The adapter is never linked into firmware.

Native MicroPython tests exercise the real crypto helpers, both complete-spend fixtures, and operation lifecycle. Both native completion fixtures passed with a 512 KiB simulator heap. Full Signer runs additionally include review, search, independent completion, and fresh-PIN journal commit using explicitly simulated flash/SE: SegWit64 passed at 512 KiB with nonce 77,927 and 4,056 ms search; Legacy92 passed at 1 MiB with nonce 486,646 and 249,282 ms search. The Legacy request includes an approximately 10 KiB change script, which is repeatedly hashed by Legacy sighash search. These differing fixtures are not directly comparable throughput benchmarks. The final combined Legacy run also passed at 512 KiB: 241,313 ms, 3,106,717 bounded steps, a 22,131-byte finalized PSBT and an 11,750-byte raw transaction. Both constructions passed independent libbitcoinconsensus verification and altered-recipient rejection after durable commit. The final Legacy run sampled 179,296 bytes allocated before PIN and 238,464 bytes after export; these are not exact peak measurements.

Simulator timing reflects the host CPU, not Cortex-M4 performance. Simulator heap sizes do not establish headroom with the full Q UI and other resident services. Physical Q timing, cancellation latency, flash durability/ECC behavior, fault behavior and realistic live memory remain validation gates. Secret-dependent search branches and table access require side-channel review; the implementation makes no constant-time claim. Explicit buffer wiping is best effort across MicroPython temporaries and big integers, not a proof that every historic heap copy has been erased.

CI runs crypto assembly through the pinned actual consensus verifier, PSBT and Signer host tests, and both native full-search fixtures with a ten-minute search-step timeout. Native MicroPython and Q builds are separate validation and are not implied by those host CI tests.

With a separately built native MicroPython binary, run the full simulated signing pipeline and consensus/mutated-recipient checks from the firmware directory:

```sh
python testing/pqsb/test_native_signer.py \
  --simulator unix/coldcard-mpy \
  --consensus-verifier ../pqsb-reference/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --heap 1M --construction both
```

Use `--heap 512K --construction both` for the constrained-heap check. Both constructions pass with absolute source paths after the compact journal, reusable script buffer and streaming hash/serialization changes. This optional driver uses real native cryptography with simulated flash/SE, and is not enabled in host-only CI. Full Q UI headroom and physical hardware behavior remain separate validation.
