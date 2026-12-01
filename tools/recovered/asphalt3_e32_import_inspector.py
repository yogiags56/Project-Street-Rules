#!/usr/bin/env python3
"""Recovered read-only E32 header/import-section inspector for Asphalt 3."""
import argparse, struct, csv
from pathlib import Path
def u32(data,off): return struct.unpack_from("<I",data,off)[0]
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("e32_image",type=Path); ap.add_argument("--csv",type=Path,default=Path("e32_import_dependencies.csv")); a=ap.parse_args()
 data=a.e32_image.read_bytes()
 if data[0x10:0x14]!=b"EPOC": raise SystemExit("Not an E32/EPOC image")
 fields={"uid1":u32(data,0),"uid2":u32(data,4),"uid3":u32(data,8),"code_size":u32(data,0x30),"data_size":u32(data,0x34),"entry_point":u32(data,0x48),"code_base":u32(data,0x4c),"data_base":u32(data,0x50),"dll_ref_count":u32(data,0x54),"export_dir_offset":u32(data,0x58),"export_dir_count":u32(data,0x5c),"text_size":u32(data,0x60),"code_offset":u32(data,0x64),"data_offset":u32(data,0x68),"import_offset":u32(data,0x6c),"code_reloc_offset":u32(data,0x70),"data_reloc_offset":u32(data,0x74),"priority_cpu_packed":u32(data,0x78)}
 imp=fields["import_offset"]; section_size=u32(data,imp); pos=imp+4; rows=[]
 for idx in range(fields["dll_ref_count"]):
  nameoff,count=struct.unpack_from("<II",data,pos); pos+=8
  slots=struct.unpack_from("<"+"I"*count,data,pos) if count else (); pos+=4*count
  start=imp+nameoff; end=data.find(b"\0",start)
  if end<0: raise SystemExit("Unterminated DLL name")
  rows.append((idx,data[start:end].decode("ascii","replace"),count,nameoff,slots))
 if pos!=imp+0x6b0: print(f"Note: block metadata ends at {pos-imp:#x}; first observed name offset is {rows[0][3]:#x}")
 with a.csv.open("w",newline="",encoding="utf-8") as f:
  w=csv.writer(f); w.writerow(["index","dll_name","import_count","name_offset","first_code_offset","last_code_offset"])
  for idx,name,count,nameoff,slots in rows: w.writerow([idx,name,count,hex(nameoff),hex(slots[0]) if slots else "",hex(slots[-1]) if slots else ""])
 print("E32 header:")
 for k,v in fields.items(): print(f"  {k}: {v:#x} ({v})")
 print(f"Import section size: {section_size:#x}; parsed blocks: {len(rows)}; import references: {sum(r[2] for r in rows)}")
 for _,name,count,_,_ in rows: print(f"  {count:3d}  {name}")
if __name__=="__main__": main()
