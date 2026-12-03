#!/usr/bin/env python3
"""Recovered read-only parser for Asphalt 3 N-Gage E32 relocation tables."""
import struct, sys, hashlib, csv
path=sys.argv[1] if len(sys.argv)>1 else "asphalt3.exe"
b=open(path,"rb").read()
CODE_RELOC,DATA_RELOC=0x16BE9C,0x16F7EC
CODE_FILE,DATA_FILE=0x9C,0x160CCC
CODE_SIZE,DATA_SIZE,BSS_SIZE=0x160C30,0xA9B8,0x5000
CODE_BASE,DATA_BASE=0x8000,0x400000
def parse(off,filebase,memsize,label):
 payload_size,declared_count=struct.unpack_from("<II",b,off); pos,end=off+8,off+8+payload_size
 entries,blocks,errors=[],[],[]
 while pos<end:
  if pos+8>end: errors.append(f"short block header at {pos:#x}"); break
  page,block_size=struct.unpack_from("<II",b,pos); start=pos; pos+=8
  if block_size<8 or block_size%4 or start+block_size>end: errors.append(f"invalid block size {block_size:#x} at {start:#x}"); break
  n=0
  while pos<start+block_size:
   word=struct.unpack_from("<H",b,pos)[0]; entry_file=pos; pos+=2
   if word==0: continue
   typ=(word>>12)&0xF; offset=word&0xFFF; site=page+offset
   if site+4>memsize: errors.append(f"site outside {label}: {site:#x}")
   if site%4: errors.append(f"unaligned site: {site:#x}")
   value=struct.unpack_from("<I",b,filebase+site)[0] if site+4<=memsize else None
   entries.append((site,typ,value,entry_file)); n+=1
  blocks.append((page,block_size,n))
 if len(entries)!=declared_count: errors.append(f"declared count {declared_count}, parsed {len(entries)}")
 if pos!=end: errors.append(f"parser ended at {pos:#x}, expected {end:#x}")
 return payload_size,declared_count,entries,blocks,errors
for label,off,filebase,memsize,base in [("code",CODE_RELOC,CODE_FILE,CODE_SIZE,CODE_BASE),("data",DATA_RELOC,DATA_FILE,DATA_SIZE,DATA_BASE)]:
 size,count,entries,blocks,errors=parse(off,filebase,memsize,label)
 print(f"{label}: payload={size:#x}, declared={count}, parsed={len(entries)}, blocks={len(blocks)}, errors={len(errors)}")
 print("encoded type counts:",{t:sum(e[1]==t for e in entries) for t in sorted(set(e[1] for e in entries))})
 if label=="code":
  classes={"CODE":0,"CODE_END_SENTINEL":0,"DATA":0,"BSS":0,"OTHER":0}
  for _,_,v,_ in entries:
   if CODE_BASE<=v<CODE_BASE+CODE_SIZE: classes["CODE"]+=1
   elif v==CODE_BASE+CODE_SIZE: classes["CODE_END_SENTINEL"]+=1
   elif DATA_BASE<=v<DATA_BASE+DATA_SIZE: classes["DATA"]+=1
   elif DATA_BASE+DATA_SIZE<=v<DATA_BASE+DATA_SIZE+BSS_SIZE: classes["BSS"]+=1
   else: classes["OTHER"]+=1
  print("pointer target ranges:",classes)
 else: print("all target values:","CODE" if all(CODE_BASE<=v<CODE_BASE+CODE_SIZE for _,_,v,_ in entries) else "mixed/outside")
 if errors: print("\n".join(errors))
