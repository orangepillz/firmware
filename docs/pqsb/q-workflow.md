# Q PQSB workflow

F5 adds a dedicated **PQSB** entry to the normal Q wallet menu. Ordinary Ready
To Sign and Scan Any QR keep their existing behavior. Use the PQSB entry for
PQSB requests; an ordinary PSBT signing screen is not a PQSB authorization.
The authoritative formats remain in the companion's `docs/coldcard-protocol/`.

F5 originally introduced derivation **v1**, whose account coordinates require a
public-metadata backup. The current integration adds **v2** for new accounts and
seed/passphrase-only discovery, while preserving v1. See [recovery-v2.md](recovery-v2.md)
for provisioning, finite enumeration, compatibility and the separate one-time
spending-authority requirement. Final replacement-device acceptance and review
remain tracked in [the plan](plan.md).

## Accounts and finite public pools

Select Bitcoin mainnet or regtest in the ordinary chain settings first. Testnet
and restricted spending-policy modes are rejected. The active wallet must have
BIP39 seed words; an imported xprv is insufficient. An accepted BIP39 passphrase
selects a distinct PQSB identity. The wallet identifier shown on Q is the full
seed-bound identifier, not an xpub or an unlimited public derivation capability.

For a newly generated Q wallet, complete optional fresh-PIN v2 provenance setup
immediately after word approval. Imported/restored wallets can discover funds but
cannot recreate that fresh signing authority. Choose **Enroll account**,
construction and profile. The profile labels describe
the upstream classical forgery-work parameters, not guaranteed quantum security.
Review the network and one-time-use implications, then enter the primary PIN.
Enrollment commits the next sequential v2 account through the authenticated
journal transition; device UID and PIN epochs do not determine keys or scripts.
Missing or stale authority history never
grants permission to sign old coordinates.

Open **Accounts**, select the account, and allocate a receive or change vault.
Each allocation requires a fresh PIN and consumes one permanent journal record.
The initial device limit is 16 lifetime vault records and 8 accounts; records
cannot be evicted or recycled. Export currently operates one vault at a time to
bound memory. Multiple exports merge into the companion's finite public pool.

Before exporting, Q shows the network, construction, profile, full wallet ID,
role/index and destination. SegWit shows its address; bare Legacy has no address
and shows its script SHA256 explicitly as a fingerprint. Compare the companion's
reconstructed script/address and identity before funding. Choose BBQr type **J**
or a `.json` file on microSD. Re-exporting an existing public record does not
allocate a new vault or reset its state. A v2 allocated-purpose export requires an
unused trusted record; spent or reserved records cannot be offered as fresh funds
destinations. Use the dedicated discovery flow for public recovery ranges.

## Payment review and signing

Prepare a payment in the matching watch-only companion. Select **Sign request**
on Q, then **Scan BBQr PSBT** or **Read microSD PSBT**. Scanner intake accepts
only BBQr type P, including single-frame transfers. Files must be real PSBTs and
fit the 32,768-byte device request limit. Parsing and funding verification occur
before approval; transport framing itself conveys no trust.

Review the wallet/network/construction/profile, selected outpoint, input amount,
fee, every recipient and independently reconstructed change output. A bare
Legacy change script is shown by its explicitly labeled SHA256 fingerprint.
Approve only after checking every output. The device permits only the documented
bounded sequence/locktime search; all approved payment fields stay frozen.

Search runs on the Q native engine in bounded slices. **P** pauses/resumes the
live search; Cancel discards it. Pause is RAM-only: leaving the flow, switching
wallet context or losing power requires a new review/search. Existing inactivity
logout remains active. Progress is a search position, not an estimated finish
time. No secret pool, solver job or search prefix leaves Q.

After finding and independently verifying a result, Q asks for a fresh primary
PIN. This is one attempt: cancellation discards the pending transition; a failed
attempt ends it and logs out. A later successful login must not accidentally
commit an earlier failed intent. Exact result bytes become exportable only after
the authenticated journal commit and readback succeed.

Choose signed PSBT **P** or final transaction **T**, then BBQr or microSD. The
companion must reconcile it against the explicitly selected original request and
independently verify consensus before export or submission. Legacy retains its
separate nonstandard funding/accepting-miner workflow. Q never broadcasts.

## Transfer controls and recovery

Every Q QR output uses BBQr framing. Enter pauses/resumes, left/right steps while
paused, **1** changes speed, **2** changes density, and Cancel returns to output
selection. Frame count and current settings are displayed. Cancelling display,
losing a scan or failing a microSD write does not undo an authorized result.
Use **Re-export signed result** to retrieve exactly the committed P/T bytes.
An unspent output, stale companion backup or restored seed is not permission for
another distinct signature. Fee replacement is unsupported after disclosure.

The dedicated scanner rejects wrong types, mixed headers, conflicting duplicate
frames, invalid encodings, trailing compressed data and oversized expansion.
Repeated identical and out-of-order frames are supported. Its cap is enforced
during decompression. Packet storage and QR pixels use PSRAM, which is temporary
transport storage and never signing authority.

## Reproducible validation

Host lifecycle tests:

```sh
python testing/pqsb/test_ux.py
python testing/pqsb/test_sim_model.py
python testing/pqsb/test_transport.py --simulator /absolute/path/unix/coldcard-mpy
```

For the actual menu/native-engine/rendered-LCD round trip, install the pinned
companion browser-test dependencies and this repository's simulator dependencies
(`ckcc.client` and Pillow). Set `NODE_PATH` to the directory containing Playwright.
Chrome must be available at the path used by `testing/pqsb/decode_rendered.cjs`.
Build the companion's locked consensus verifier, then run:

```sh
python testing/pqsb/test_q_flow.py \
  --companion /absolute/path/PQSB \
  --consensus-verifier /absolute/path/PQSB/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify \
  --output /absolute/path/new-evidence-directory
```

Add `--construction legacy` for the expensive Legacy search or `--network main`
for offline mainnet fixture handling. Each run requires a fresh evidence directory
and exports only deliberately public simulator test-wallet data. Funding is a
synthetic transaction, never a live funded output. This test invokes actual menu
actions and the native signer, captures native LCD QR pixels, decodes them through
the companion's maintained browser QR decoder and compares exact microSD bytes.
It injects encoded request frames at the simulated scanner queue; it does not
claim to test physical scanner optics or browser camera capture in this harness.
Companion camera tests remain separate until the joint F6 flow joins those paths.

The initial SegWit v1 frozen-heap run passed with a 2,580-byte unsigned request,
6,497-byte signed PSBT (14 LCD frames), and 4,039-byte transaction (9 frames).
Public receive/change exports used 9 frames each. Consensus verification, altered
output rejection, fresh-intent rejection, device replay rejection and byte-exact
read-only result re-export passed. Search took 3.896 seconds on the host including
test pause/resume; the complete run took 35.849 seconds. Collected GC samples after
commit were 315,072 bytes allocated / 203,008 free, not a peak measurement or Q
hardware performance claim. The reviewed Q build passed with text 1,275,052, data 188
and BSS 27,484 bytes; the final development-signed artifact is recorded in [delivery-record.md](delivery-record.md).

The full Legacy92 regtest GUI run also passed at 512 KiB on reviewed code
`7e8a9da29c46e272008735ec65c80ec75559c663`: 20,458-byte request,
22,132-byte signed PSBT (48 frames), and 11,751-byte transaction (26 frames).
Public receive/change batches each used 35 frames; exact signed-result re-export
used 48. Fresh-PIN commit, actual LCD/SD equality, independent consensus,
altered-output/new-intent/device replay rejection and RAM pause/resume passed.
Search took 241.633 seconds and the whole run 338.126 seconds on the host.
After commit, GC samples were 315,904 bytes allocated / 202,176 free, not peaks.
This is frozen simulator evidence with modeled SE/flash, not physical-Q timing.
The reviewed memory fixes preserve protocol bytes: public material is separated
from wiped secrets before reconstruction, symbolic stack identities use compact
integers, funding hashes stream validated ranges, and duplicate public commitments
are checked by sorting a temporary reference list instead of a second hash set.

The ordinary simulator compiles shared source into a 9 MiB heap. For a separate
bounded-heap check, `make -C unix frozen-q-ui` builds
`external/micropython/ports/unix/coldcard-mpy-pqsb-frozen` with shared modules frozen
and Unix hardware models retained. The normal simulator binary is unchanged.
Use `COLDCARD_SIM_BINARY` to select this binary and `COLDCARD_SIM_HEAP=512k` to
bound its heap. See [baseline.md](baseline.md) for toolchain/host compiler flags.

`--pqsb-model` explicitly enables a file-backed journal and simulated
authentication counter. Pair it with `--segregate` for disposable isolated
tests. Its files are under that simulator's working directory; they do not
model physical power-failure durability, secure-element rollback resistance or
real Q timing. Ordinary simulator runs do not enable this model.

The explicit model also allocates its 4 MiB simulated PSRAM through host `calloc`
outside the MicroPython GC heap, reflecting that Q PSRAM is external memory.
The normal Unix simulator instead stores PSRAM in a 4 MiB Python bytearray, which
cannot fit a 512 KiB heap. This process-lifetime model allocation is released on
simulator exit; it is not a measurement of physical memory timing or durability.

The frozen Unix model still uses host object widths, file-backed storage and
simulated peripherals. Native-rendered QR pixel decoding is separate from
physical optics. Physical Q scanner reliability, secure-element behavior and
flash fault qualification have not been tested. F6 live-chain acceptance and
F7 final build artifacts remain separate delivery gates.
