#!/usr/bin/env python3
"""Sparse ARM-state and RTTI fingerprint checker for Asphalt 3 Stage 4D-3K."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path

EXPECTED_SHA256="7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
FILE_CODE_OFFSET,CODE_BASE,CODE_SIZE=0x9C,0x8000,0x160C30
INSTRUCTION_FINGERPRINTS={
0xE1F50:0xE1A0C00D,0xE1F78:0xE3A02044,0xE1F88:0xE5933000,0xE1F94:0xE12FFF33,
0xE1FBC:0xE3A02050,0xE1FD0:0xE5933000,0xE1FE0:0xE12FFF33,0xE2000:0xE3A00FC5,
0xE2060:0xE582320C,0xE2068:0xE3A03000,0xE2078:0xE5823208,0xE2110:0xEB00115C,
0xE2114:0xE3500020,0xE6688:0xE1A0C00D,0xE675C:0xEB002660,0xF00E4:0xE1A0C00D,
0xF0154:0xE3A02050,0xF0170:0xE12FFF33,0xF0190:0xE3A00028,0xF01B8:0xEB000139,
0xF02AC:0xE3A03020,0xF06A4:0xE1A0C00D,0xF06D8:0xE5823000,0xF06EC:0xE5823000,
0xF0704:0xE582300C,0xF0710:0xE5823010,0xF071C:0xE5823014,0xF0728:0xE5823018,
0xF0734:0xE582301C,0xF0740:0xE5823020,0xF074C:0xE5823024}
LITERAL_FINGERPRINTS={0xF07B4:0x001525A8,0xF07B8:0x00152614}
RTTI_FINGERPRINTS={
"A_IFile":(0x142C44,0x0008007B,0x00142C38,None),
"CArchivedFile":(0x142C5C,0x0008007F,0x00142C4C,0x00142C44),
"CSymbianFile":(0x142C78,0x0008007F,0x00142C68,0x00142C44),
"CStreamBuffer":(0x142C94,0x0008007F,0x00142C84,0x00142C44),
"CArchivedFileManager":(0x1451B0,0x0008007F,0x00145198,0x001451EC)}
def va_to_file_offset(va):
    if not CODE_BASE<=va<CODE_BASE+CODE_SIZE: raise ValueError(f"VA outside code section: 0x{va:X}")
    return FILE_CODE_OFFSET+va-CODE_BASE
def read_u32(data,va):
    off=va_to_file_offset(va)
    if off+4>len(data): raise ValueError(f"file too short for VA 0x{va:X}")
    return int.from_bytes(data[off:off+4],"little")
def analyze(path,strict_hash=True):
    path=Path(path); data=path.read_bytes(); digest=hashlib.sha256(data).hexdigest()
    if strict_hash and digest!=EXPECTED_SHA256: raise ValueError(f"unexpected executable SHA-256: {digest}")
    if len(data)!=1_505_312: raise ValueError(f"unexpected executable size: {len(data)}")
    instructions={f"0x{va:08X}":{"expected":f"0x{w:08X}","actual":f"0x{read_u32(data,va):08X}","match":read_u32(data,va)==w} for va,w in INSTRUCTION_FINGERPRINTS.items()}
    literals={f"0x{va:08X}":{"expected":f"0x{w:08X}","actual":f"0x{read_u32(data,va):08X}","match":read_u32(data,va)==w} for va,w in LITERAL_FINGERPRINTS.items()}
    rtti={}
    for name,(va,vptr,nameptr,baseptr) in RTTI_FINGERPRINTS.items():
        actual=[read_u32(data,va+i) for i in (0,4)]; expected=[vptr,nameptr]
        if baseptr is not None: actual.append(read_u32(data,va+8)); expected.append(baseptr)
        rtti[name]={"typeinfo_va":f"0x{va:08X}","expected_words":[f"0x{x:08X}" for x in expected],"actual_words":[f"0x{x:08X}" for x in actual],"match":actual==expected}
    all_matches=all(x["match"] for group in (instructions,literals,rtti) for x in group.values())
    return {"stage":"4D-3K","input":str(path),"file_size":len(data),"sha256":digest,"expected_sha256":EXPECTED_SHA256,"strict_hash":strict_hash,"instruction_fingerprints":instructions,"literal_fingerprints":literals,"rtti_fingerprints":rtti,"fingerprint_count":len(instructions)+len(literals)+len(rtti),"all_fingerprints_match":all_matches,"interpretation":{"E1F50":"CFileManagerS wrapper tries wrapped-interface vtable slots +0x44 and +0x50 before fallback.","E6688_F00E4":"Fallback requests an interface pointer through slot +0x50 and constructs a CFileS wrapper.","F06A4":"CFileS stores the wrapped-interface pointer at object +0x0C, installs two vtable address points, and clears fields +0x10 through +0x24.","file_backend_rtti":"CArchivedFile, CSymbianFile and CStreamBuffer RTTI records share A_IFile as a base; this does not identify the runtime concrete object.","manager_rtti":"CArchivedFileManager has RTTI; its base pointer is not yet resolved to a readable class name."},"limitations":["Sparse ARM-state fingerprints, not full disassembly.","Exact source-level names/signatures of vtable slots +0x44 and +0x50 remain unknown.","Runtime concrete class behind the returned interface pointer is not identified.","CArchivedFileManager RTTI base pointer is unresolved.","No runtime/emulator execution was performed."]}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("executable"); ap.add_argument("--allow-different-hash",action="store_true"); ap.add_argument("--json"); a=ap.parse_args()
    r=analyze(a.executable,strict_hash=not a.allow_different_hash); rendered=json.dumps(r,indent=2)
    if a.json: Path(a.json).write_text(rendered+"\n",encoding="utf-8")
    print(rendered); return 0 if r["all_fingerprints_match"] else 1
if __name__=="__main__": raise SystemExit(main())
