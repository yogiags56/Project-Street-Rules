#!/usr/bin/env python3
"""Stage 4D-3M: verify CArchivedFileManager entry initialization and stream reads."""
from __future__ import annotations
import argparse, hashlib, json, struct
from pathlib import Path
EXPECTED_SHA256 = "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
EXPECTED_SIZE = 1_505_312
CODE_FILE_OFFSET, CODE_BASE = 0x9C, 0x8000
WORDS = {0x59020:0xE0806281,0x59024:0xE2866004,0x5902C:0xE3A01020,0x5903C:0xE7930104,0x5904C:0xEBFEE5A2,0x5905C:0xEBFEE7D6,0x59080:0xEBFEE801,0x59084:0xE586000C,0x59088:0xE1A0A000,0x59090:0xE5863008,0x59098:0xEBFEE7FB,0x5909C:0xE5860004,0x590A4:0xEB01D02F,0x590AC:0xE5860010,0x590BC:0xEBFEE729,0x5916C:0xE2860014,0x59174:0xEB000140,0x59184:0xE88C0007,0x12FBC:0xE1A0C00D,0x1308C:0xE1A0C00D,0x12D68:0xE1A0C00D}
CALLS={0x5904C:0x126DC,0x5905C:0x12FBC,0x59080:0x1308C,0x59098:0x1308C,0x590A4:0xCD168,0x590BC:0x12D68,0x59174:0x5967C,0x130A4:0x12D68}
def code_offset(va): return CODE_FILE_OFFSET+(va-CODE_BASE)
def read_u32(data,va):
    off=code_offset(va)
    if off<0 or off+4>len(data): raise ValueError(f"VA outside executable: 0x{va:X}")
    return struct.unpack_from("<I",data,off)[0]
def decode_bl_target(va,word):
    if (word&0x0F000000)!=0x0B000000: raise ValueError(f"instruction at 0x{va:X} is not ARM BL")
    imm=word&0x00FFFFFF
    if imm&0x00800000: imm-=1<<24
    return (va+8+(imm<<2))&0xFFFFFFFF
def analyze(path):
    data=Path(path).read_bytes(); digest=hashlib.sha256(data).hexdigest()
    if len(data)!=EXPECTED_SIZE or digest!=EXPECTED_SHA256: raise ValueError(f"Unexpected executable identity: size={len(data)}, sha256={digest}")
    fingerprints={f"0x{va:08X}":{"expected":f"0x{expected:08X}","actual":f"0x{read_u32(data,va):08X}","match":read_u32(data,va)==expected} for va,expected in WORDS.items()}
    calls={}
    for va,target in CALLS.items():
        word=read_u32(data,va); actual=decode_bl_target(va,word)
        calls[f"0x{va:08X}"]={"instruction":f"0x{word:08X}","target":f"0x{actual:08X}","expected_target":f"0x{target:08X}","match":actual==target}
    return {"stage":"4D-3M","input":{"size":len(data),"sha256":digest},"entry_base_expression":"manager + index * 32 + 4","entry_size_bytes":32,"entry_fields":[{"offset":"0x00","observed":"zeroed by the 32-byte initialization","semantics":"unknown"},{"offset":"0x04","observed":"second 32-bit value read by helper 0x1308C","semantics":"unknown header field"},{"offset":"0x08","observed":"first 32-bit value plus 8","semantics":"derived boundary/offset candidate; exact meaning unknown"},{"offset":"0x0C","observed":"first 32-bit value read by helper 0x1308C","semantics":"used as byte count for subsequent bounded read"},{"offset":"0x10","observed":"pointer returned by helper 0xCD168","semantics":"allocated/read destination buffer candidate"},{"offset":"0x14","observed":"first word of three-word subrecord","semantics":"unknown"},{"offset":"0x18","observed":"second word of three-word subrecord","semantics":"unknown"},{"offset":"0x1C","observed":"third word of three-word subrecord","semantics":"unknown"}],"instruction_fingerprints":fingerprints,"direct_call_targets":calls,"checks":{"all_instruction_fingerprints_match":all(x["match"] for x in fingerprints.values()),"all_direct_call_targets_match":all(x["match"] for x in calls.values())},"interpretation":["Each entry address is manager + index*32 + 4 and 32 bytes are cleared.","The first stream word is stored at entry+0x0C and passed as the byte count to bounded reader 0x12D68.","The second stream word is stored at entry+0x04; its semantics are unknown.","The first stream word is also passed to 0xCD168; its returned pointer is stored at entry+0x10 and used as the read destination.","A three-word auxiliary subrecord is copied beginning at entry+0x14; semantics remain unknown.","Helper 0x1308C reads exactly four bytes through 0x12D68.","Helper 0x12FBC returns a size-like value from object fields or a virtual call through slot +0x1C."],"limitations":["No semantic names are assigned to the two header words or three-word auxiliary record.","Allocation helper 0xCD168 is described by observed behavior, not a proven source-level name.","The concrete interface class returned by factory 0x126DC remains unresolved.","Static ARM-state analysis only; no emulator/runtime execution was performed."]}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('executable'); ap.add_argument('--json'); a=ap.parse_args()
    r=analyze(a.executable); rendered=json.dumps(r,indent=2)
    if a.json: Path(a.json).write_text(rendered+'\n')
    print(rendered); return 0 if all(r['checks'].values()) else 1
if __name__=='__main__': raise SystemExit(main())
