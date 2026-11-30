#!/usr/bin/env python3
"""Probe the first 12 bytes of decompressed Asphalt 3 BSP resources.
This is an inventory tool, not a decoder. Values are reported as six LE u16s.
"""
import argparse, os, struct, csv, hashlib
p=argparse.ArgumentParser()
p.add_argument('directory', help='Directory containing decompressed .bsp files')
p.add_argument('-o','--output',default='bsp_header_inventory.csv')
a=p.parse_args()
rows=[]
for root,_,files in os.walk(a.directory):
 for fn in sorted(files):
  if not fn.lower().endswith('.bsp'): continue
  path=os.path.join(root,fn); data=open(path,'rb').read()
  vals=struct.unpack('<6H',data[:12]) if len(data)>=12 else (None,)*6
  rows.append({'file':os.path.relpath(path,a.directory),'size':len(data),**{f'u16_{i}':v for i,v in enumerate(vals)},'sha256':hashlib.sha256(data).hexdigest()})
if not rows: raise SystemExit('No .bsp files found')
with open(a.output,'w',newline='',encoding='utf-8') as f:
 w=csv.DictWriter(f,fieldnames=rows[0].keys());w.writeheader();w.writerows(rows)
print(f'Inventoried {len(rows)} BSP files -> {a.output}')
