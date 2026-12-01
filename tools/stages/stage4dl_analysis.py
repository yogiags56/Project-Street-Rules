#!/usr/bin/env python3
"""Stage 4D-3L evidence checker for CArchivedFileManager/BAR linkage."""
from __future__ import annotations
import argparse, hashlib, json, struct
from pathlib import Path

EXPECTED_SHA256 = '7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c'
EXPECTED_SIZE = 1_505_312
CODE_FILE_OFFSET, CODE_BASE = 0x9C, 0x8000
DATA_FILE_OFFSET, DATA_BASE = 0x160CCC, 0x400000
DATA_TABLE_VA = 0x403C20
EXPECTED_ARCHIVES = ['main.bar','carsa.bar','carsb.bar','tracksa.bar','tracksb.bar','tracksc.bar','tracksd.bar','trackse.bar','tracksf.bar','tracksg.bar','tracksh.bar','sounds.bar']
INS = {
    0x58794: 0xE92DDDF0, 0x587AC: 0xE5803000, 0x588EC: 0xEB0001C5,
    0x59008: 0xE1A0C00D, 0x5902C: 0xE3A01020, 0x5903C: 0xE7930104,
    0x5904C: 0xEBFEE5A2, 0x590BC: 0xEBFEE729, 0x58C84: 0xE1A0C00D,
    0x58E38: 0xE1A0C00D,
}
RTTI = {
    'CArchivedFileManager': (0x1451B0, 0x00145198, 0x001451EC),
    'CSingleton<1,CArchivedFileManager>': (0x1451EC, 0x00145230, 0x001451E0),
    'CSingletonNoAutoConstruct<1,CArchivedFileManager>': (0x1451E0, 0x001451F8, 0x00143140),
    'ISingleton': (0x143140, 0x00143178, None),
}
def sha(b): return hashlib.sha256(b).hexdigest()
def code_off(va): return CODE_FILE_OFFSET + va-CODE_BASE
def data_off(va): return DATA_FILE_OFFSET + va-DATA_BASE
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
def read_cstr_code(b,va):
    o=code_off(va); end=b.find(b'\0',o)
    if end < 0: raise ValueError(f'Unterminated string at VA 0x{va:X}')
    return b[o:end].decode('ascii','replace')
def analyze(path):
    b=Path(path).read_bytes(); digest=sha(b)
    if len(b)!=EXPECTED_SIZE or digest!=EXPECTED_SHA256:
        raise ValueError(f'Unexpected original executable: size={len(b)} sha256={digest}')
    inst={f'0x{va:08X}': {'expected':f'0x{word:08X}','actual':f'0x{u32(b,code_off(va)):08X}','match':u32(b,code_off(va))==word} for va,word in INS.items()}
    rtti={}
    for name,(va,nameptr,baseptr) in RTTI.items():
        actual_vptr=u32(b,code_off(va)); actual_name=u32(b,code_off(va+4)); actual_base=u32(b,code_off(va+8)) if baseptr is not None else None
        rtti[name]={'typeinfo_va':f'0x{va:08X}','name':read_cstr_code(b,actual_name),'name_pointer':f'0x{actual_name:08X}','base_pointer':None if actual_base is None else f'0x{actual_base:08X}','expected_name_pointer':f'0x{nameptr:08X}','expected_base_pointer':None if baseptr is None else f'0x{baseptr:08X}','valid':actual_name==nameptr and (baseptr is None or actual_base==baseptr) and actual_vptr in (0x8007B,0x8007F)}
    table=[]
    for i in range(12):
        ptr=u32(b,data_off(DATA_TABLE_VA+i*4)); name=read_cstr_code(b,ptr)
        table.append({'index':i,'pointer':f'0x{ptr:08X}','name':name})
    vtable={'typeinfo_pointer':f'0x{u32(b,code_off(0x14518C)):08X}','address_point':f'0x{0x145190:08X}','entries':[f'0x{u32(b,code_off(0x145190+i*4)):08X}' for i in range(2)]}
    return {'stage':'4D-3L','input':{'file':str(path),'size':len(b),'sha256':digest},'instruction_fingerprints':inst,'rtti_chain':rtti,'archive_name_table_va':f'0x{DATA_TABLE_VA:08X}','archive_names':table,'archive_vtable':vtable,'checks':{'instruction_fingerprints_match':all(x['match'] for x in inst.values()),'rtti_chain_valid':all(x['valid'] for x in rtti.values()),'archive_names_match':[x['name'] for x in table]==EXPECTED_ARCHIVES,'archive_vtable_typeinfo_matches':vtable['typeinfo_pointer']=='0x001451B0'},'interpretation':['CArchivedFileManager RTTI base chain resolves through CSingleton<1,CArchivedFileManager>, then CSingletonNoAutoConstruct<1,CArchivedFileManager>, then ISingleton.','The manager construction path invokes 0x59008 for each of 12 entries.','0x59008 indexes the 12-pointer table at data VA 0x403C20; names match main.bar, carsa.bar, carsb.bar, tracksa.bar through tracksh.bar, and sounds.bar.','0x59008 calls shared factory 0x126DC with observed flags 0x13, obtains stream size through 0x12FBC, and calls bounded read helper 0x12D68.','This establishes CArchivedFileManager as the concrete owner/initializer of the 12-file BAR set and connects it to the shared factory/reader path.'],'limitations':['Exact source-level method names/signatures remain unknown.','This does not prove the CFileS wrapper is the concrete object returned by the BAR factory.','trackobj.bar.ngdat remains a separate provider path.','No runtime/emulator execution was performed; analysis is static and fingerprint-based.']}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('executable'); ap.add_argument('--json'); a=ap.parse_args()
    r=analyze(a.executable)
    if a.json: Path(a.json).write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(r,indent=2))
    return 0 if all(r['checks'].values()) else 1
if __name__=='__main__': raise SystemExit(main())
