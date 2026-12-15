#!/usr/bin/env python3
"""Audit BAR/NGDAT index structure and the observed length-prefixed zlib wrapper."""
from __future__ import annotations
import argparse, hashlib, json, struct, zlib
from pathlib import Path
from src.asphalt3.bar import parse

def audit(path: Path) -> dict:
    data, data_start, data_size, entries = parse(path)
    resources=[]
    flag_counts={}
    for i,(name,flag,offset) in enumerate(entries):
        end=entries[i+1][2] if i+1<len(entries) else data_size
        raw=data[data_start+offset:data_start+end]
        flag_counts[str(flag)]=flag_counts.get(str(flag),0)+1
        wrapped=len(raw)>=6 and raw[4:6]==b"\x78\x9c"
        status="not_wrapped"
        decoded_size=None
        declared_size=None
        error=None
        if wrapped:
            declared_size=int.from_bytes(raw[:4],"big")
            try:
                unpacked=zlib.decompress(raw[4:])
                decoded_size=len(unpacked)
                status="decoded" if decoded_size==declared_size else "length_mismatch"
            except zlib.error as exc:
                status="zlib_error"
                error=str(exc)
        resources.append({
            "index":i,"name":name,"flag":flag,"offset":offset,
            "stored_size":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "wrapper_candidate":wrapped,"declared_uncompressed_size":declared_size,
            "decoded_size":decoded_size,"decode_status":status,"decode_error":error
        })
    counts={s:sum(x["decode_status"]==s for x in resources)
            for s in ("decoded","zlib_error","length_mismatch","not_wrapped")}
    return {
        "archive":path.name,"file_size":len(data),
        "index_size":struct.unpack_from("<I",data,0)[0],
        "data_size":data_size,"data_offset":data_start,
        "sha256":hashlib.sha256(data).hexdigest(),
        "entry_count":len(entries),"flag_counts":flag_counts,
        "wrapper_candidate_count":sum(x["wrapper_candidate"] for x in resources),
        "decode_counts":counts,"resources":resources
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archives",nargs="+",type=Path)
    p.add_argument("--json",type=Path,required=True)
    a=p.parse_args()
    results=[audit(x) for x in a.archives]
    a.json.parent.mkdir(parents=True,exist_ok=True)
    a.json.write_text(json.dumps(results,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    print(f"Audited {len(results)} archives / {sum(x['entry_count'] for x in results)} entries; "
          f"{sum(x['decode_counts']['decoded'] for x in results)} decoded; "
          f"{sum(x['decode_counts']['zlib_error'] for x in results)} zlib errors.")
    return 0
if __name__=="__main__": raise SystemExit(main())
