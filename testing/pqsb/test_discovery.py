#!/usr/bin/env python3
"""Native differential tests: intentionally public test seed, no Q process."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

def pinned_fixtures(companion):
    from test_derivation import fixtures
    fixtures(companion)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--companion',type=Path,required=True)
    parser.add_argument('--simulator',type=Path,required=True)
    parser.add_argument('--firmware',type=Path,required=True)
    parser.add_argument('--sweep',action='store_true',help='also run full3328 public sweep under512KiB')
    args=parser.parse_args()
    pinned_fixtures(args.companion.resolve())
    shared=Path(__file__).resolve().parents[2]/'shared'
    fixtures=args.companion.resolve()/'pqai-btc-everything/implementation-app/tests/coldcard'
    vectors={v:json.loads((fixtures/f'derivation-v{v}-vectors.json').read_text()) for v in (1,)}
    public={v:json.loads((fixtures/f'public-v{v}-vectors.json').read_text()) for v in (1,)}
    with tempfile.TemporaryDirectory(prefix='pqsb-v1-') as folder:
        bundle=Path(folder)/'public-test-bundle.jsonl';out=Path(folder)/'discovery.ndjson'
        with bundle.open('w') as stream:
            stream.write(json.dumps(dict(seed=vectors[1]['binary_seed_hex'],roots={str(v):vectors[v]['root_hex'] for v in (1,)}))+'\n')
            for version in (1,):
                for item,batch in zip(vectors[version]['vectors'],public[version]):
                    digest=hashlib.sha256()
                    for row in item['scalars']:
                        for scalar in row:digest.update(bytes.fromhex(scalar))
                    for scalar in item['auxiliary']:digest.update(bytes.fromhex(scalar))
                    digest.update(bytes.fromhex(item['cosigner']))
                    stream.write(json.dumps(dict(version=version,coords=item['coordinates_hex'],secret_hash=digest.hexdigest(),batch=batch))+'\n')
        subprocess.run([str(args.simulator.resolve()),'-X','heapsize=512K',str(Path(__file__).with_name('discovery_sim.py')),
                        str(bundle),str(shared),str(args.firmware.resolve()/'shared'),str(out)],check=True)
        import sys
        sys.path.insert(0,str(args.companion.resolve()/'pqai-btc-everything/implementation-app'))
        from qsb2.coldcard.discovery import import_stream
        from qsb2.coldcard.store import Store
        store=Store(Path(folder)/'watch.sqlite')
        with out.open('rb') as stream:result=import_stream(store,stream)
        assert result['batches']==64
        wallet=store.wallet(result['wallet_ids'][0])
        assert wallet['allocation_disabled'] and wallet['discovery']['ranges']['receive']==[['0','63']]
        print('PASS actual companion imports native streamed export, exact0..63 coverage, allocation disabled')
        if args.sweep:
            subprocess.run([str(args.simulator.resolve()),'-X','heapsize=512K',
                str(Path(__file__).with_name('sweep_sim.py')),str(shared),
                str(args.firmware.resolve()/'shared'),folder],check=True)
            from qsb2.coldcard.public import parse_public
            with (Path(folder)/'pqsb-sweep.ndjson').open('rb') as stream:
                count=0
                for line in stream:
                    batch=parse_public(line)
                    assert batch['purpose']=='discovery'
                    count+=1
                assert count==3328
            print('PASS companion validates every native sweep public batch')


if __name__=='__main__':main()
