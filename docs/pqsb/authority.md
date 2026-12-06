# Deterministic derivation and device authority (F3)

This is the historical v1 implementation record. Its UID/epoch-derived account
namespace remains supported and requires public metadata for recovery. Newly
created v2 wallets use the enumerable namespace and separate provenance policy in
[recovery-v2.md](recovery-v2.md); do not apply the v1 account rules below to v2.

This increment implements Q modules and an internal, tested API. It does not yet
provide the payment-review UI, a PQSB signer, PSBT authorization, or the required
BBQr round trip. Those remain F4–F6 gates. Physical Q flash/SE power-fault testing
has not been performed. Do not interpret simulator tests as hardware qualification.

## Shared derivation and public format

The authoritative specification is in
[orangepillz/PQSB](https://github.com/orangepillz/PQSB/tree/e68db54b65a94b11eb94c6bc03d437000079ed3e/pqai-btc-everything/implementation-app/docs/coldcard-protocol).
Firmware independently implements derivation v1. It does not vendor the upstream
PQSB implementation. The external differential harness verifies that commit and
these fixture SHA-256 hashes before testing:

- `derivation-v1-vectors.json`: `273d5e7765c303d3ac5e9e334d32ea93950f552906e7377ff5d9c69b1c353d03`
- `public-v1-vectors.json`: `dde35f0a8a3016645623158a8f73ef4d4830873bf0ac433b4d1811ce5724e20f`

All 26 combinations of supported network/construction/profile fixtures match
secret scalars, auxiliary secrets, cosigner, wallet tag, public batch and reference
script. These are public, compromised test seeds, never production material.
Both mainnet and regtest coordinates exist; this is not a claim of signing support.

`pqsb_derive` takes the active **64-byte BIP39 binary seed**, including the actual
passphrase, through the specified HMAC-SHA512 root and stream domains. It never
derives the root from an xpub, xprv, or elliptic-curve private key. Encodings,
rejection sampling, Fisher–Yates shuffle, scalar cells and Legacy rejection rules
match the shared specification. Scalar-to-public-point conversion uses a native
HDNode only as an explicitly blanked scalar container, with no BIP32 derivation.

`pqsb_context` derives ordinary word-wallet roots on demand. The two explicit
passphrase-application paths capture a root before the BIP39 binary seed is wiped,
bind it to the accepted active secret, and activate it only after the temporary
wallet switch succeeds. Cancelled and failed applications wipe pending roots.
Switching active secrets and logout clear retained roots. Imported xprvs and raw
BIP32 master secrets cannot supply a BIP39 PQSB root. A saved passphrase-derived
xprv alone cannot recover that root: reapply the original words and passphrase.
Mutable owned buffers and native HDNodes are explicitly cleared. Python bigint
intermediates and interpreter/native temporary copies cannot be fully zeroized;
this is best-effort cleanup, not a complete heap-erasure guarantee.

## Authority is separate from seed recovery

A seed deterministically recovers vault secrets. It cannot prove that a prior
spend was never disclosed. Neither an unspent chain output, a restored web backup,
a restored device backup, nor a second device grants permission to sign again.
Imported public coordinates are for recovery/inspection, not enrollment of old
signing authority. This increment deliberately offers no missing-history reset.

New local authority accounts use the shared hash of the full public device UID
and a fresh authenticated enrollment epoch. The resulting public account ID is
part of the recovery coordinates; save it with the public batch. It is not secret
entropy. A different device cannot enroll an old account as fresh. This does not
prevent a seed owner, other firmware, or other software from deliberately reusing
recovered secrets; trusted-firmware and secure-element nonrollback assumptions
remain necessary.

The global journal spans active passphrases and temporary wallets. Its MAC key is
HMAC-SHA512 of the persistent primary BIP39 binary seed with empty passphrase over
`COLDCARD-PQSB/JOURNAL-AUTH\0 || U16BE(1) || UID12`, truncated to 32 bytes. This is a
separate domain, never an active-vault root. A persistent primary word seed is
required even when spending from a temporary/passphrase wallet. Persistent xprv
and temporary-only installations are unsupported for authority. Seed replacement
locks the prior installation's history rather than migrating it implicitly.

The authenticated secure-element last-successful-login marker is the journal
epoch. Reading counter0 before and after a separate empty-PIN setup probe gives a
stable `lastgood = counter0 - num_fails`. No PIN verification or counter increment
is requested by that probe; it does not replace the singleton's authenticated
session. Wrong PIN attempts can advance counter0 without advancing lastgood.
Counter jumps on successful login are measured, never assumed to be one.

Central `PinAttempt.login` and `change` wrappers freeze the predecessor before an
SE mutation and verify it afterward. Only a successful, nonblank primary login
with an authenticated advancing lastgood equal to counter0, no delta mode and no
trick flags can carry authority. Failure locks PQSB while preserving ordinary
Bitcoin login results and exceptions. Unsupported simulator backends cannot grant
authority. The model tests explicitly inject their simulated SE/flash backend.

**Each successful-login epoch has exactly one authoritative journal content.**
Ordinary login carries unchanged history once. For an approved operation, trusted
device code freezes its candidate first, then obtains a fresh ordinary PIN login.
The first journal at that new epoch contains the allocation or the exact completed
result; it never writes an unused carry-forward state and then a spent state at
the same epoch. Active-wallet identity is checked across the prompt. Failed PIN
attempts and cancellation discard the prepared intent.

The completed result must be committed and physically read back before any
spend-enabling bytes are released. Read-only re-export returns those exact stored
bytes. A different fee, transaction, witness, opening, or request for the same
vault is rejected. The F4 signer additionally validates what those result bytes mean;
the journal is not a transaction verifier and grants no authority to host claims.

F4 adds a reserved-change state: unused is `0`, an exact authorized result is `1`,
and change committed by an authorized input is `2`. The input result and change
reservation enter the same snapshot. Reserved change can later be spent, but
cannot return to unused or be reserved by a second originating payment.

Pending candidates use a compact, separately authenticated `PQSBINT1` RAM format.
They are not valid flash journals at the predecessor epoch: adding padding and a
marker, or changing the magic, cannot turn an intent into an authenticated journal.
The pre-login flash snapshot retains its original authenticated header, payload
and MAC after checking every padding byte and the commit marker. Authentication
after login uses these frozen bytes, never a reread of a mutable predecessor.

## Storage, bounds and interruption behavior

Q has volatile PSRAM. This implementation does **not** use PSRAM, ordinary settings,
a filesystem flush, or an encrypted unused flag as durable signing evidence.
The Q-specific linker reserves `0x08160000..0x08180000` as two raw 64 KiB slots.
The existing 512 KiB filesystem remains at `0x08180000..0x08200000`; Mk4 layout is
unchanged. The reservation is not an ELF load section. Signing and Q upgrade paths
limit the actual firmware image/copy length to `0x140000` bytes from `0x08020000`.
Older firmware and low-level flashing can still destroy history; loss then locks
PQSB rather than authorizing another disclosure. Bootloader protections and
development-firmware warnings are not weakened.

Each canonical snapshot has a 32-byte header (magic `PQSBJNL1`, UID12, epoch U32BE,
payload length U32BE, four zero bytes), bounded binary account/vault records,
HMAC-SHA256, erased `FF` padding and final eight-byte `PQSBOK01` marker. Account
records contain context38, tag32, enrollment epoch and two U72BE allocation floors.
Vault records contain wallet ID32, role, index U64BE, lifecycle state, request hash32
and exact result bytes with U32BE length. Duplicate coordinates, missing allocation
records, malformed metadata, shrinking history and changed spent results fail.
Only current-epoch authenticated snapshots are eligible. Divergent valid snapshots
at the same epoch lock. Earlier epochs are never a fallback.

The native compact-commit API accepts the immutable authenticated prefix and
generates canonical padding and the marker in bounded programming units. Python
hashes the same complete physical image in small chunks for its retry latch,
and independently checks every readback byte. The on-flash format is unchanged.
Streaming HMAC construction avoids an extra payload-sized RAM copy and is tested
against the existing native HMAC implementation.

The native backend synchronously erases only the inactive slot, checks each HAL
status, programs fresh aligned eight-byte units, reads physical flash with data
cache bypass, verifies the body before the marker, then compares the full image.
Detected ECC errors reject the operation. A nonreturning ECC fault cannot be
recovered by Python. No code silently marks modified firmware as approved: normal
world-checksum/development-firmware warnings remain intact.

There is no atomic transaction spanning the secure element and MCU flash. Power
loss after lastgood advances but before the matching journal commits strands the
old history and locks PQSB. A torn internal-flash ECC word can also affect reboot
availability before the application starts. Neither that availability nor write
latency has been qualified on physical Q hardware. Model faults establish logical
fail-closed behavior only; they do not establish hardware durability.

Initial capacity is eight account records and **16 total lifetime vault records**,
with all exact authorized results fitting together in one 64 KiB snapshot. Batch
allocation is bounded by remaining records and never evicts a spent tombstone.
The shared public format permits larger batches, but this device increment does
not. Capacity is checked before committing; exhaustion requires a future reviewed
migration design, not deletion of history. The finite pool is not an unlimited
BIP32 xpub. UI capacity/error reporting and complete signing transport follow in F5.

## Reproducible checks

From the firmware checkout, with the companion checkout at `../pqsb`:

```sh
python testing/pqsb/test_derivation.py --companion ../pqsb --simulator unix/coldcard-mpy
python testing/pqsb/test_context.py --simulator unix/coldcard-mpy
python testing/pqsb/test_wallet.py --companion ../pqsb --simulator unix/coldcard-mpy
python testing/pqsb/test_journal.py
python testing/pqsb/test_authority.py
python testing/pqsb/test_journal_layout.py
python testing/pqsb/test_upgrade_bounds.py
```

Layout checks invoke the real ARM assembler/linker when they are on PATH. Host
models cover stale backups, wrong device/key/epoch, interrupted erase/body/marker/
readback, same-epoch alternatives, exact replay, allocation/disclosure rollback,
capacity, PIN failure gaps, normal/trick/delta outcomes, seed replacement, active
wallet switches, and central wrapper compatibility. Native MicroPython/ngu checks
exercise the actual implementation separately from the host cryptographic shims.

The native journal model uses temporary host files outside the MicroPython heap,
real ngu MACs and the actual coordinator. It does not emulate flash ECC. Example
(use a fresh disposable file prefix; the model overwrites its `.0`/`.1` files):

```sh
unix/coldcard-mpy -X heapsize=512K testing/pqsb/authority_sim.py shared /tmp/pqsb-authority-test 32768
unix/coldcard-mpy -X heapsize=640K testing/pqsb/authority_sim.py shared /tmp/pqsb-authority-max
```

At the merged F3 revision, the 16-record model passed at a 512 KiB heap with the maximum 64,122-byte result
and subsequent carry-forward (sampled allocation 486,592 bytes, minimum sampled
free 31,552 bytes). The file-backed model charges no fake flash bytes to the heap.
These are sampled host-model figures, not exact peaks or physical Q UI headroom;
an independent review run of the same maximum-result test sampled only 6,304
bytes free (511,840 bytes allocated). Available headroom is therefore strongly
runtime/path/fragmentation-sensitive, not a guaranteed 31 KiB allowance. See
[engine.md](engine.md) for current complete-signer memory evidence. Memory failure after an SE
transition can strand authority just like a failed flash commit; this availability
limitation must not be hidden.

With F4 compact snapshots/commits and streaming HMAC, the same 16-record,
64,122-byte result test passed at 512 KiB through preparation, fresh-epoch commit,
and carry-forward: sampled maximum allocation 460,736 bytes and minimum free
57,408 bytes. These remain host-model samples, not guaranteed physical-Q headroom.

The ARM GNU 15.3.Rel2 Q build including all F3 modules passed with text 1,205,352,
data 188 and BSS 27,484 bytes; linker reservation and RNG checks passed. The default
simulator built and booted testnet/mainnet/regtest with normal USB chain/version
responses. No physical Q was flashed. These are increment validation results;
the final complete firmware artifact is still an F7 deliverable.
