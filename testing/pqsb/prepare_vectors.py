#!/usr/bin/env python3
"""Regenerate and verify PUBLIC compromised v1/v2 fixtures into a new directory.

This test-only oracle is not a companion wallet/key-derivation capability.
It never accepts user mnemonic, seed, or private-key inputs.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    app=args.companion.resolve()/'pqai-btc-everything/implementation-app'
    fixtures=app/'tests/coldcard'
    sys.path[:0]=[str(fixtures),str(app)]
    spec=importlib.util.spec_from_file_location('pqsb_public_fixture_oracle',fixtures/'vectors.py')
    oracle=importlib.util.module_from_spec(spec);spec.loader.exec_module(oracle)
    from qsb2.coldcard import public
    args.output.mkdir(parents=True,exist_ok=False)
    hashes={}
    all_secrets={}
    for version in (1,2):
        secret=oracle.generate(version)
        assert len(secret['vectors'])==26
        assert secret==json.loads((fixtures/f'derivation-v{version}-vectors.json').read_text())
        batches=[]
        for item in secret['vectors']:
            legacy=item['construction']=='legacy'
            vault=dict(role=item['role'],index=str(item['index']),cosigner=item['public_key'],
                scalar_commitments=item['scalar_commitments'] if legacy else [item['commitments']],
                auxiliary_commitments=item['commitments'] if legacy else [])
            batch=public.make_public_batch(network=item['network'],construction=item['construction'],
                profile=item['profile'],account=item['account'],wallet_tag=item['wallet_tag'],
                vaults=[vault],version=version)
            assert public.reconstruct_public(batch)[0]['script']==item['script_hex']
            batches.append(batch)
        assert batches==json.loads((fixtures/f'public-v{version}-vectors.json').read_text())
        for name,value in ((f'derivation-v{version}-vectors.json',secret),(f'public-v{version}-vectors.json',batches)):
            raw=(json.dumps(value,indent=2)+'\n').encode()
            (args.output/name).write_bytes(raw);hashes[name]=hashlib.sha256(raw).hexdigest()
        all_secrets[version]=secret
    assert all_secrets[1]['binary_seed_hex']==all_secrets[2]['binary_seed_hex']
    result=dict(status='PASS',public_compromised_fixtures=True,versions=[1,2],vectors=52,
                network_profiles_each_version=26,sha256=hashes)
    (args.output/'manifest.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
