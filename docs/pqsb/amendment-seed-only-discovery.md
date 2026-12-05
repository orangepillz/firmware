# Seed-only replacement-device discovery amendment

Accepted user amendment, December 5, 2026. This supersedes conflicting recovery
requirements in the original request and deterministic/watch-only amendment.
Construction/network scope, watch-only boundary, PSBT/BBQr and reviewed PR process
remain required.

## Required experience

Restore the original BIP39 mnemonic and passphrase on a replacement Q with a
different UID and fresh journal; use a fresh companion to discover funded PQSB
vaults. No original device, exported account identifier, UID, enrollment counter,
public backup, random salt or separately retained coordinates may be required.
Public backups may accelerate recovery and preserve labels/history only.

The existing v1 account identifier depends on device UID and enrollment epoch and
does not meet this requirement. Preserve v1 byte-for-byte with an explicit
public-metadata recovery label. Introduce a new version for enumerable accounts;
never reinterpret old exports or silently migrate funded vaults.

## Derivation and discovery

Root the corrected scheme in the BIP39 binary seed. Discovery coordinates must be
seed-computable integer indexes or members of a finite explicitly specified set.
Separate version, network, construction, profile, account, role, vault index and
secret purpose. Device authentication epochs may authorize signing but must not
determine recoverable keys, scripts, addresses or account namespaces.

Specify supported versions/networks/constructions/profiles, account and both-role
enumeration, initial ranges, gap limits, extension rules, stopping conditions,
user expansion, sparse and allocated-but-unfunded indexes, multiple accounts,
progress/cancellation/resume, and measured derivation/scan costs. A finite scan
does not prove that no funds exist beyond its coverage. Ordinary allocation must
not permit undocumented gaps that defeat the promised discovery algorithm.

The replacement Q generates public batches. The companion imports/reconstructs
and scans its configured Core backend, reports exact coverage/results and guides
further Q batches. Expansion requests are untrusted and convey no authority.
Retain BBQr and microSD. Never export mnemonic/passphrase/binary seed/root/scalar
pools/auxiliary secrets/secret solver jobs to browser, backend or subprocesses.
Associate discovered UTXOs with exact coordinates for PSBTs; Q independently
verifies ownership and scripts.

## Discovery is not signing authority

Report three separate guarantees: deterministic keys, wallet/UTXO discovery,
and safe authorization of a new spend. An unspent output or absent history cannot
exclude a previously signed but unbroadcast transaction. A fresh UID, enrollment
epoch, empty journal or seed restoration must not authorize a different spend of
an old vault. If safe spending without original trusted authority is unestablished,
fail closed and label recovery discovery-only, never full spend recovery. This
limitation is not permission to retain metadata-dependent discovery.

Multiple devices share one deterministic namespace. Independent journals do not
coordinate one-time use. Define allocation/recovery behavior, prevent casual
reissue of used or ambiguously allocated vaults, and explain that never-broadcast
allocations cannot be inferred from the chain. Do not introduce a new mandatory
recovery secret or backup artifact.

## Implementation and acceptance

Update authoritative derivation, public-wallet and PSBT specifications and both
repository plans, implement versioned Q discovery and companion coverage, and add
matching vectors. Every PR retains gh-process-pr independent review, including
derivation separation, discovery, compatibility, authority and multi-device risks.

Isolated regtest acceptance must create A from a known mnemonic/passphrase,
generate multiple receive/change vaults and fund later indexes and supported
account/profile combinations. B has a different UID and fresh journal, receives
only the mnemonic/passphrase, and starts with a fresh companion. Public-batch
discovery must reproduce identical identities/scripts and find every funded test
vault within documented bounds, map UTXOs to coordinates, prepare real PSBTs, and
reject authorization where trusted one-time history is absent.

Also test wrong passphrases, network separation, empty gaps, expanded ranges,
cancellation/restart, change, old-format compatibility and two-device equality.
Verify mainnet derivation/address behavior offline. No real funding, mainnet
broadcast, hardware flashing or releases are authorized.

Recovery is incomplete until this seed/passphrase-only discovery works with no
auxiliary metadata. Report safe-spending capability, required authority evidence
and unresolved construction limitations separately.
