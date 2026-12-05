# Native MicroPython/ngu test of actual firmware; PUBLIC compromised fixtures only.
# Run via test_derivation.py, which verifies the companion commit/fixture hashes.
import sys
import json
import gc
from uhashlib import sha256
import ngu
import uctypes
from ubinascii import unhexlify, hexlify
bundle_path, shared = sys.argv[1:]
sys.path.insert(0, shared)
# Isolate the exact stash blank_object function without initializing simulator UI.
# ngu/uctypes and their native crypto are real; no crypto shim is used here.
source = open(shared + '/stash.py').read()
blank_source = source[source.index('def blank_object('):source.index('\ndef len_to_numwords')]
namespace = {'ngu': ngu, 'uctypes': uctypes}
exec(blank_source, namespace)
stash = type('StashOnlyBlank', (), {'blank_object': staticmethod(namespace['blank_object'])})
sys.modules['stash'] = stash
del source, blank_source
import pqsb_derive as d
with open(bundle_path) as stream:
    header = json.loads(stream.readline())
    root = d.root_from_binary_seed(unhexlify(header['seed']))
    assert hexlify(root).decode() == header['root']
    count = 0
    try:
        for line in stream:
            vector = json.loads(line)
            gc.collect()
            coords = unhexlify(vector['coords'])
            assert hexlify(d.wallet_tag(root, coords)).decode() == vector['tag']
            material = d.derive(root, coords)
            try:
                secret = sha256()
                for row in material.scalars:
                    for scalar in row:
                        secret.update(scalar)
                for scalar in material.auxiliary:
                    secret.update(scalar)
                secret.update(material.cosigner)
                assert hexlify(secret.digest()).decode() == vector['secret']
                batch = material.public_batch()
                vault = batch['vaults'][0]
                visible = sha256()
                for item in (batch['wallet_id'], vault['cosigner']):
                    visible.update(unhexlify(item))
                for row in vault['scalar_commitments']:
                    for item in row:
                        visible.update(unhexlify(item))
                for item in vault['auxiliary_commitments']:
                    visible.update(unhexlify(item))
                assert hexlify(visible.digest()).decode() == vector['public']
            finally:
                material.close()
            assert all(not any(v) for row in material.scalars for v in row)
            assert all(not any(v) for v in material.auxiliary)
            assert not any(material.cosigner)
            print('native derivation PASS', batch['network'], batch['construction'], batch['profile'])
            del material, batch, vault, vector
            count += 1
    finally:
        stash.blank_object(root)
assert count == 26 and not any(root)
print('PASS: 26 native MicroPython/ngu fixtures; not physical Q measurements')
