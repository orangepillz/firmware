# PQSB reference harness

This is an offline development harness, **not a device signer or wallet**. It
imports the current `pqai-btc-everything/implementation-app` at PQSB commit
`944bc932151ea61bfd4774b6855a36a2b96b62bb`. Earlier `implementation-main`, CUDA,
and Metal snapshots are not the default construction.

The reference is an external checkout: no upstream implementation source is
vendored here. No LICENSE/COPYING grant was located in that pinned repository;
resolve reuse terms before incorporating its implementation into distributable
firmware. Coldcard's existing `COPYING-CC` remains applicable to this repository.

## Run

Use Python 3.12 or later and Rust/C++ for the optional consensus verifier. From
the firmware root, with the reference cloned alongside this checkout:

```sh
git clone https://github.com/EspressoSystems/PQSB.git ../pqsb-reference
git -C ../pqsb-reference checkout 944bc932151ea61bfd4774b6855a36a2b96b62bb
python3 tools/pqsb/reference.py --reference ../pqsb-reference
(cd ../pqsb-reference/pqai-btc-everything/implementation-app/verifier && cargo build --release --locked)
python3 tools/pqsb/reference.py --reference ../pqsb-reference --consensus
```

`--consensus` is a required verification mode, not a best-effort check: missing
or failing verifier builds fail the suite. The verifier uses the reference's
committed Cargo.lock and Bitcoin Core's `libbitcoinconsensus`; it does not run a
node, test mempool acceptance, submit transactions, or prove full contextual
consensus validity. Without the flag the output explicitly says model only.
The harness refuses a different reference commit or modified tracked files.

## Coverage and boundaries

- Golden script, commitment and sighash digests for all six current SegWit pins
  levels (64, 72, 80, 87, 88, 95) and seven Legacy levels (92 through 140).
- Deterministic public test randomness; fixtures are labelled NONPRODUCTION and
  must never be funded. The test RNG is scoped to fixture construction and is
  absent from production/device code. No expensive search or secret export is
  required to run these tests.
- Mainnet and regtest P2WSH address encoding and wrong-network rejection.
- Transaction serialization compared with Coldcard's existing test serializer;
  SegWit and Legacy SIGHASH_ALL digests independently assembled using those
  objects. Golden SegWit digests cover each OP_CODESEPARATOR suffix. Legacy
  nonce digests cover separator stripping; the public Legacy spend also
  exercises its actual FindAndDelete behavior through the reference model and,
  when required, the consensus library.
- Published SegWit pins level-88 and Legacy level-124 transactions, loaded from
  the pinned reference's public fixtures. Both valid spends pass; altered
  recipient, amount, outpoint, sequence, locktime and signature fail. SegWit
  pin-tag, opening and index mutations also fail.
- SegWit public lock script rebuilt from commitments and cosigner public key;
  reference P2WSH witness policy-size checks. Actual mempool policy acceptance
  remains a separate regtest task. Legacy funding/spending is nonstandard and
  requires a miner willing to include it.

These checks establish the reference contract. They do not demonstrate Q
firmware integration, mainnet signing, hardware throughput, quantum security,
or safe one-time persistent state. Level labels are upstream classical
forgery-work estimates, not quantum bit-security claims.

To propose regenerated vectors, write a new file and inspect its diff; the
command refuses to overwrite any existing file:

```sh
python3 tools/pqsb/reference.py --reference ../pqsb-reference --emit-fixtures /tmp/pqsb-candidate.json
diff -u testing/pqsb/reference-v1.json /tmp/pqsb-candidate.json
```

Do not regenerate expected outputs merely to make a failing test pass.
