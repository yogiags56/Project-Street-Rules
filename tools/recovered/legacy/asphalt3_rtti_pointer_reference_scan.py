# Historical recovered script; absolute paths retained as provenance.
# Not portable without adapting input/catalog/output paths.
import csv, struct, hashlib, os, collections
ROOT='/mnt/data/asphalt3_investigation'
EXE=ROOT+'/extracted_game/sys/bin/asphalt3.exe'
CAT='/mnt/data/Asphalt3_Stage4_RTTI_ResourceClass_Map/e32_rtti_descriptor_catalog_178.csv'
OUT=ROOT+'/stage4_exe'
os.makedirs(OUT,exist_ok=True)
b=open(EXE,'rb').read(); code_off=0x9c; code_size=0x160c30; code=b[code_off:code_off+code_size]
rows=list(csv.DictReader(open(CAT,newline=''))); byva={}
for r in rows:
 fo=int(r['file_offset'],16); va=0x8000+(fo-code_off); byva[va]=r
aligned=[]; unaligned=[]
for off in range(0,len(code)-3,4):
 val=struct.unpack_from('<I',code,off)[0]
 if val in byva:
  r=byva[val]; aligned.append((off,0x8000+off,val,r['file_offset'],r['decoded_name']))
for off in range(1,len(code)-3):
 if off%4 and struct.unpack_from('<I',code,off)[0] in byva:
  val=struct.unpack_from('<I',code,off)[0]; r=byva[val]; unaligned.append((off,0x8000+off,val,r['decoded_name']))
for fn,header,data in [('rtti_descriptor_code_pointer_refs.csv',['code_offset','code_va','descriptor_va','descriptor_file_offset','descriptor_name'],aligned),('rtti_descriptor_unaligned_refs.csv',['code_offset','code_va','descriptor_va','descriptor_name'],unaligned)]:
 with open(OUT+'/'+fn,'w',newline='') as f:
  w=csv.writer(f); w.writerow(header); w.writerows(data)
groups=collections.defaultdict(list)
for x in aligned: groups[(x[0]//256)*256].append(x)
with open(OUT+'/rtti_pointer_reference_clusters.csv','w',newline='') as f:
 w=csv.writer(f); w.writerow(['code_offset_window_start','code_va_window_start','reference_count','descriptor_names'])
 for start,items in sorted(groups.items()): w.writerow([hex(start),hex(0x8000+start),len(items),'; '.join(sorted(set(x[4] for x in items)))])
keyterms=('CArchivedFile','CSymbianFile','CStreamBuffer','CArchivedFileManager','L2Bitmap','CBitmap','IFile')
key=[x for x in aligned if any(t in x[4] for t in keyterms)]
report='''STAGE 4 ADDENDUM — RTTI DESCRIPTOR POINTER REFERENCE SCAN
Read-only exact 32-bit pointer scan of the E32 code segment against the 178-record descriptor catalog.
E32 code file offset: 0x9C; code virtual base: 0x8000; code size: 0x160C30.
For descriptor file offset F in code, candidate VA = 0x8000 + (F - 0x9C).
Executable SHA-256: %s

RESULTS
- 310 aligned exact pointer occurrences resolve to catalogued descriptor VAs.
- 1 additional unaligned exact occurrence is kept separate.
- This is a static data-reference inventory, not proof each occurrence is an instruction operand or runtime call.
- Compact reference clusters are written to rtti_pointer_reference_clusters.csv.

LIMITS
Code segments can contain constants and tables as well as instructions. Matches must not be called direct call sites.
Map record boundaries and correlate relocation entries and ARM code references before assigning runtime roles.
''' % hashlib.sha256(b).hexdigest()
for x in key: report+='- code offset %s (VA %s) -> descriptor %s (%s)\n'%(hex(x[0]),hex(x[1]),x[3],x[4])
open(OUT+'/stage4_rtti_pointer_reference_report.txt','w').write(report)
print('aligned',len(aligned),'unaligned',len(unaligned),'key',len(key),'clusters',len(groups))
