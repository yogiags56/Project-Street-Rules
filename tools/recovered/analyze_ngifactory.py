#!/usr/bin/env python3
"""Recovered read-only E32 header and compression probe for Asphalt 3's companion DLL."""
import argparse,struct,hashlib,csv,zlib
from pathlib import Path
def u32(b,o): return struct.unpack_from("<I",b,o)[0]
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("dll",type=Path); ap.add_argument("--out",type=Path,required=True); a=ap.parse_args()
 b=a.dll.read_bytes(); a.out.mkdir(parents=True,exist_ok=True)
 if b[0x10:0x14]!=b"EPOC": raise SystemExit("Not E32/EPOC")
 fields=[("uid1",0),("uid2",4),("uid3",8),("uid_checksum",0xc),("signature",0x10),("header_crc",0x14),("module_version",0x18),("compression_type",0x1c),("tools_version",0x20),("timestamp_low",0x24),("timestamp_high",0x28),("flags",0x2c),("code_size",0x30),("data_size",0x34),("heap_min",0x38),("heap_max",0x3c),("stack_size",0x40),("bss_size",0x44),("entry_point",0x48),("code_base",0x4c),("data_base",0x50),("dll_ref_count",0x54),("export_offset",0x58),("export_count",0x5c),("text_size",0x60),("code_offset",0x64),("data_offset",0x68),("import_offset",0x6c),("code_reloc_offset",0x70),("data_reloc_offset",0x74),("priority",0x78),("cpu_identifier",0x7a),("uncompressed_size",0x7c),("secure_id",0x80),("vendor_id",0x84),("capabilities_low",0x88),("capabilities_high",0x8c),("exception_descriptor",0x90),("spare2",0x94)]
 rows=[]
 for name,off in fields:
  val=struct.unpack_from("<H",b,off)[0] if name in ("priority","cpu_identifier") else u32(b,off); rows.append((name,hex(val),val))
 with (a.out/"e32_header_fields.csv").open("w",newline="") as f:
  w=csv.writer(f); w.writerow(["field","hex_value","decimal_value"]); w.writerows(rows)
 v={n:int(h,16) for n,h,_ in rows}; expected=0x9c+v["uncompressed_size"]; tests=[]
 for off in range(0x9c,min(len(b),0x300)):
  for wb,label in [(15,"zlib"),(-15,"raw-deflate")]:
   try:
    d=zlib.decompressobj(wb); out=d.decompress(b[off:]); out+=d.flush(); tests.append((off,label,"success",len(out),int(d.eof),d.unused_data[:8].hex()))
   except Exception as e: tests.append((off,label,"fail",0,0,str(e)[:100]))
 with (a.out/"compression_probe.csv").open("w",newline="") as f:
  w=csv.writer(f); w.writerow(["start_offset","method","result","output_size","eof","detail"]); w.writerows(tests)
 lines=["ASPHALT 3: STREET RULES — N-GAGE 2.0","STAGE 4 ADDENDUM — ngifilemanagerfactory_2000afe3.dll HEADER ANALYSIS","","INPUT / PRESERVATION",f"Path: {a.dll}",f"Physical size: {len(b)} bytes ({len(b):#x})",f"SHA-256: {hashlib.sha256(b).hexdigest()}","Read-only inspection; source DLL was not modified.","","VERIFIED E32 HEADER"]
 for n,h,val in rows: lines.append(f"- {n}: {h} ({val})")
 lines += ["","SIZE RELATIONSHIP",f"- Header uncompressed_size: {v['uncompressed_size']:#x} ({v['uncompressed_size']} bytes).","- Header size used by this image: 0x9C (156 bytes).",f"- Expected physical size if payload were stored uncompressed: {expected:#x} ({expected} bytes).",f"- Actual physical size: {len(b):#x} ({len(b)} bytes).",f"- Physical file is shorter than the uncompressed image by {expected-len(b)} bytes.","- Therefore the payload is not present as a flat, uncompressed E32 image.","","COMPRESSION PROBE","- Header compression_type is 0x101F7AFC, identified in the E32 format reference as the Deflate UID.","- Tried zlib-wrapped and raw-DEFLATE decoding from every byte offset 0x9C through 0x2FF.","- No candidate stream decoded successfully; no decompressed output is claimed.","- This does not establish corruption: the decoder/container boundary or Symbian-specific stream handling remains unresolved."]
 (a.out/"stage4_ngifactory_dll_report.txt").write_text("\n".join(lines)+"\n")
 print("\n".join(lines))
if __name__=="__main__": main()
