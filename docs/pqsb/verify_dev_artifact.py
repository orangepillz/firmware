#!/usr/bin/env python3
"""Read-only independent Q development artifact verifier. Never signs/flashes.

Uses only the public key and ecdsa; does not import/execute signit or DFU tools.
Header/DFU layouts are restricted to the reviewed single-image Q format.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib
from ecdsa import SECP256k1, VerifyingKey

KEY0_PEM_SHA256 = 'b307f95ab9738bb2394d02e0f42b3577f1ef6c84e27711a3e265736e1095a123'
HEADER_AT, BODY_AT = 0x3f80, 0x4000
MAX_BIN = 0x140000

def require(condition, message):
    if not condition:
        raise ValueError(message)

def bounded(path, limit):
    with Path(path).open('rb') as stream:
        value=stream.read(limit+1)
    require(len(value)<=limit, 'file exceeds supported size: '+str(path))
    return value

def sha(value):
    return hashlib.sha256(value).hexdigest()

def verify(binary, dfu, pem, expected_version, vectors=None, body=None):
    require(256*1024<=len(binary)<=MAX_BIN and len(binary)%4096==0,'invalid Q binary length/alignment')
    fields=struct.unpack('<I8s8sIIII8s20s64s',binary[HEADER_AT:BODY_AT])
    magic,stamp,version,keynum,length,flags,compat,best,future,signature=fields
    require(magic==0xcc001234,'invalid firmware magic')
    require(keynum==0 and compat==0x10,'expected development key0 and Q1-only compatibility')
    require(length==len(binary),'header/file length mismatch')
    require(flags==0 and best==bytes(8) and future==bytes(20),'unexpected upgrade flags/reserved metadata')
    require(all((v>>4)<=9 and (v&15)<=9 for v in stamp),'invalid BCD timestamp')
    version_text=version.split(b'\0',1)[0].decode('ascii')
    require(version==version_text.encode().ljust(8,b'\0'),'noncanonical version field')
    require(version_text==expected_version,'version differs from reviewed build expectation')
    require(sha(pem)==KEY0_PEM_SHA256,'not the pinned public development key0 PEM')
    key=VerifyingKey.from_pem(pem)
    require(key.curve==SECP256k1,'unexpected signature curve')
    inner=hashlib.sha256(binary[:BODY_AT-64]);inner.update(binary[BODY_AT:])
    digest=hashlib.sha256(inner.digest()).digest()
    require(key.verify_digest(signature,digest),'invalid ECDSA signature')
    # Strict single target/element; reject bootloader/factory or appended payloads.
    require(len(dfu)>=309,'truncated DFU')
    magic,version_dfu,dfu_size,targets=struct.unpack_from('<5sBIB',dfu)
    require((magic,version_dfu,targets)==(b'DfuSe',1,1),'unexpected DFU prefix/targets')
    require(dfu_size==len(dfu)-16,'DFU prefix size mismatch')
    target,alt,named,name,target_size,elements=struct.unpack_from('<6sBI255sII',dfu,11)
    require(target==b'Target' and alt==0 and named==1 and elements==1,'unexpected DFU target/element layout')
    address,element_size=struct.unpack_from('<II',dfu,285)
    require(address==0x08020000,'unexpected flash address (not firmware-only Q)')
    require(target_size==8+element_size and 293+element_size==dfu_size,'DFU target length mismatch')
    require(dfu[293:dfu_size]==binary,'DFU payload differs from inspected BIN')
    device,product,vendor,revision,ufd,suffix_len,crc=struct.unpack_from('<4H3sBI',dfu,dfu_size)
    require((device,product,vendor,revision,ufd,suffix_len)==(0,0xdf11,0x0483,0x011a,b'UFD',16),'unexpected DFU suffix')
    require(crc==((~zlib.crc32(dfu[:-4]))&0xffffffff),'DFU CRC mismatch')
    matches=None
    if vectors is not None or body is not None:
        require(vectors is not None and body is not None,'both unsigned parts required')
        require(len(vectors)<=HEADER_AT and len(body)>=256*1024,'invalid unsigned build parts')
        require(binary[:HEADER_AT]==vectors.ljust(HEADER_AT,b'\xff'),'vector bytes differ from unsigned build')
        require(binary[BODY_AT:]==body.ljust((len(body)+4095)&~4095,b'\xff'),'body bytes differ from unsigned build')
        matches=True
    return dict(scope='File verification only; development key0, vendor-unsigned; no hardware/release claim',
                pubkey_num=0,hw_compat='Q1',ecdsa_correct=True,version=version_text,timestamp_bcd=stamp.hex(),
                dfu_payload_matches_bin=True,matches_unsigned_build=matches,
                binary=dict(bytes=len(binary),sha256=sha(binary)),dfu=dict(bytes=len(dfu),sha256=sha(dfu)),
                public_key_sha256=sha(pem))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bin',type=Path,required=True);p.add_argument('--dfu',type=Path,required=True)
    p.add_argument('--public-key',type=Path,required=True);p.add_argument('--expected-version',required=True)
    p.add_argument('--build-dir',type=Path,help='Also compare unsigned firmware0.bin/firmware1.bin')
    a=p.parse_args()
    try:
        result=verify(bounded(a.bin,MAX_BIN),bounded(a.dfu,MAX_BIN+309),bounded(a.public_key,4096),a.expected_version,
            bounded(a.build_dir/'firmware0.bin',HEADER_AT) if a.build_dir else None,
            bounded(a.build_dir/'firmware1.bin',MAX_BIN) if a.build_dir else None)
    except Exception as exc:
        p.exit(1,'Artifact verification FAILED: '+str(exc)+'\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
