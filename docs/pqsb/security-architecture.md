# Deterministic PQSB security architecture

The sole protocol is enumerable v1. Exact derivation, public JSON, discovery and
PSBT encodings are authoritative in the companion's `docs/coldcard-protocol/`
specifications. Firmware implements them independently and checks matching public
fixtures. [authority.md](authority.md), [recovery.md](recovery.md) and
[engine.md](engine.md) describe the implemented boundaries. This document is not
an independent cryptographic audit or physical-device qualification.

## Deterministic identity

The root input is the active 64-byte BIP39 binary seed, including the passphrase.
HMAC-SHA512 uses `PQSB/ROOT\0 || U16BE(1)`. Domain-separated streams bind network,
construction, profile, canonical account, role and vault index. Accounts encode
28 zero bytes followed by a big-endian u32 index. UID and authentication counters
never affect keys, scripts or addresses. They protect device-local authority.
An xpub or imported xprv cannot supply the BIP39 root. Reapply the original words
and passphrase to recover it.

The normal finite allocation range is account0..7, receive/change index0..15,
with eight device-wide account records and sixteen lifetime vault records. A
full discovery sweep covers all 3,328 coordinates across both constructions and
13 profiles on the selected network. Explicit bounded requests support broader
inspection; a finite scan cannot prove absence outside its coverage.

## Construction and chain boundaries

SegWit P2WSH supports profiles64,72,80,87,88,95. Advanced bare Legacy supports
92,100,108,116,124,132,140. Mainnet and regtest identities are separate; other
networks are rejected. Level labels are upstream classical forgery-work estimates,
not guaranteed quantum security or a recommendation to put value at risk.
No solver parameter is weakened for convenience. Native search and completion
are independently checked against Bitcoin consensus.

Legacy funding and spends are nonstandard and require an explicitly accepting
miner. Successful consensus validation does not establish ordinary relay policy.
Mainnet acceptance is offline with synthetic public funding only. No real funds,
mainnet broadcast, physical flashing, vendor attestation or release is authorized
by simulator tests.

## One-time signing authority

Seed-only recovery reconstructs secrets and public scripts, not proof that those
secrets were never disclosed. An unspent output or fresh device cannot restore
one-time authorization. Only fresh hardware-generated and approved primary words,
followed immediately by the optional fresh-PIN provisioning flow on erased
history, establish source-bound provenance. Imported or restored seeds remain
discovery-only. Passphrases use separate identities under the original provenance.
Discovery freezes further enrollment/allocation before unallocated public output.

The journal authenticates UID, primary source and successful-login epoch. Each
epoch has one content. Prepared results and change reservations are committed
and fully read back before any spend-enabling bytes leave Q. Re-export returns
only the exact stored result. Changed requests, missing history, rollback and
failed transitions cannot create fresh authority. Neither a web database nor a
chain rescan is signing evidence. Power loss between secure-element advancement
and flash commit can strand history; availability is not guaranteed.

## Public-only companion and transport

The companion stores public batches, coordinates, scripts, funding observations
and PSBTs. It cannot derive secret material. Purpose distinguishes fresh allocated
public records from discovery records. Chain observation cannot make a coordinate
fresh again. Browser backups preserve state; they never reset device authority.

BBQr J carries bounded JSON; P carries PSBT; T carries final transactions. Frames
and file names are untrusted transport. Q checks exact metadata, funding bytes,
request binding, input ownership, every output and change allocation before user
approval. Network inclusion and unspent status remain host-chain observations.
The Q holds all secret-dependent search and final signing. It does not expose a
host solver oracle or root/secret export interface.

## Runtime and evidence limits

Active roots and mutable owned buffers are wiped on cancellation/context change;
Python bigint and runtime copies prevent a complete heap-erasure guarantee.
The native simulator exercises a bounded 512 KiB heap and modeled secure-element
and flash interfaces. Source/binary-specific acceptance records distinguish these
models from physical hardware. Scanner optics, flash ECC/power-fault durability,
secure-element behavior and physical-Q timing remain unqualified. Historical
pre-reset evidence is retained without relabeling it as current protocol evidence.
