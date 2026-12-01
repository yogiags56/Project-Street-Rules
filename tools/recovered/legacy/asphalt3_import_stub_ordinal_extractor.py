# Historical recovered script; original absolute paths retained as provenance.
# Not portable without adapting the input/output paths for a local research copy.
import struct, csv, collections, hashlib, os, zipfile
src='/mnt/data/asphalt3_investigation/extracted_game/sys/bin/asphalt3.exe'
b=open(src,'rb').read(); imp=0x16B684; code_file=0x9C; n=struct.unpack_from('<I',b,0x54)[0]
cur=imp+4; rows=[]
for di in range(n):
 nameoff,count=struct.unpack_from('<II',b,cur); cur+=8
 vals=struct.unpack_from('<'+'I'*count,b,cur) if count else (); cur+=4*count
 end=b.find(b'\0',imp+nameoff); name=b[imp+nameoff:end].decode('ascii','replace')
 for j,coff in enumerate(vals):
  fo=code_file+coff; ordv=struct.unpack_from('<I',b,fo)[0]; raw=b[fo:fo+16]
  rows.append({'dll':name,'index_in_dll':j,'stub_code_offset':f'0x{coff:06X}','file_offset':f'0x{fo:06X}','ordinal':ordv,'ordinal_hex':f'0x{ordv:X}','bytes16':raw.hex()})
print('total',len(rows))
for name in dict.fromkeys(x['dll'] for x in rows):
 rr=[x for x in rows if x['dll']==name]; vals=[x['ordinal'] for x in rr]
 print('\n',name,'count',len(rr),'ordinal minmax',hex(min(vals)),hex(max(vals)),'unique',len(set(vals)))
 print('freq',collections.Counter(vals).most_common(30))
 print('first',[(x['stub_code_offset'],x['ordinal_hex'],x['bytes16']) for x in rr[:4]])
out='/mnt/data/asphalt3_investigation/stage4_exe'; os.makedirs(out,exist_ok=True)
with open(out+'/e32_import_stub_ordinal_map.csv','w',newline='') as f:
 w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
