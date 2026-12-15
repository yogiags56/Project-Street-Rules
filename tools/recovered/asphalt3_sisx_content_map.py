#!/usr/bin/env python3
"""Build a PKG-003 content map from a multipart N-Gage SIS package.

Extracted binaries and commercial assets are written only to a caller-selected
local directory. The script emits metadata and hashes, never commits payloads.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, re, xml.etree.ElementTree as ET
from pathlib import Path
try:
    from .asphalt3_sisx_extractor import extract_multipart
except ImportError:
    from asphalt3_sisx_extractor import extract_multipart

NS = {"n": "http://www.n-gage.nokia.com/schemas/DPB/GameMetadata/1.2"}

def parse_gameparts(path: Path) -> list[dict]:
    root = ET.parse(path).getroot()
    result, seen = [], set()
    for node in root.findall(".//n:GameParts", NS):
        get = lambda tag: (node.findtext(f"n:{tag}", default="", namespaces=NS) or "").strip()
        cids = [(x.text or "").strip() for x in node.findall("n:CID", NS)]
        numbers = []
        for cid in cids:
            match = re.fullmatch(r"cid:(\d+)@content\.nokia\.com", cid)
            if not match:
                raise ValueError(f"unsupported CID format: {cid!r}")
            if cid in seen:
                raise ValueError(f"duplicate CID across GameParts: {cid}")
            seen.add(cid)
            numbers.append(int(match.group(1)))
        ordered = bool(numbers) and numbers == sorted(numbers, key=lambda n: (n % 2 == 0, n))
        result.append({
            "gamepart_id": get("GamePartID"), "description": get("Description"),
            "main_part": get("MainPartFlag"), "priority": get("Priority"),
            "protected": get("ProtectedFlag"), "master_cid": get("MasterCID"),
            "cid_count": len(cids), "unique_cid_count": len(set(cids)),
            "cid_first": min(numbers) if numbers else None,
            "cid_last": max(numbers) if numbers else None,
            "cid_order": "odd_then_even" if ordered else "listed",
            "cids": cids,
        })
    return result

def build_mapping(package: Path, out: Path) -> dict:
    parts = extract_multipart(package, out / "extracted")
    metadata = [Path(x["local_path"]) for part in parts for x in part["extracted_files"]
                if x["target"].lower().endswith("\\metadata.xml")]
    if len(metadata) != 1:
        raise ValueError(f"expected one metadata.xml, found {len(metadata)}")
    gameparts = parse_gameparts(metadata[0])
    physical, verified = [], True
    for part_no, part in enumerate(parts, 1):
        for item in part["extracted_files"]:
            target = item["target"]
            base = target.replace("\\", "/").rsplit("/", 1)[-1]
            is_archive = base.lower().endswith((".bar", ".bar.ngdat"))
            is_exe = base.lower() in {"asphalt3.exe", "asphalt3.exev", "ngifilemanagerfactory_2000afe3.dll"}
            physical.append({
                "sis_part": part_no, "package": part["package_name"], "vendor": part["vendor"],
                "file_index": item["file_index"], "target": target, "basename": base,
                "size_bytes": item["actual_size"], "sha1": item["sha1"], "sha256": item["sha256"],
                "sha1_matches_controller": item["sha1_matches_controller"],
                "is_archive_payload": is_archive, "is_executable_payload": is_exe,
            })
            verified &= item["sha1_matches_controller"] is True
    cids = [cid for gp in gameparts for cid in gp["cids"]]
    nums = [int(re.search(r"cid:(\d+)", cid).group(1)) for cid in cids]
    archives = [x for x in physical if x["is_archive_payload"]]
    executables = [x for x in physical if x["is_executable_payload"]]
    result = {
        "input": package.name, "input_size_bytes": package.stat().st_size,
        "sis_parts": len(parts), "sis_file_payloads": len(physical),
        "controller_sha1_verified": sum(x["sha1_matches_controller"] is True for x in physical),
        "controller_sha1_total": len(physical), "all_controller_sha1_verified": verified,
        "gameparts": len(gameparts), "cid_total": len(cids), "cid_unique": len(set(cids)),
        "cid_numeric_min": min(nums) if nums else None, "cid_numeric_max": max(nums) if nums else None,
        "archive_payload_count": len(archives), "executable_payload_count": len(executables),
        "executable_sha256": {x["basename"]: x["sha256"] for x in executables},
        "mapping_limit": "No explicit CID-to-SIS-file, CID-to-BAR, or CID-to-BAR-entry mapping is present in this package metadata. No such relationship is inferred.",
        "gameparts_detail": gameparts, "physical_files": physical,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "PKG003_content_map.json").write_text(json.dumps(result, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    with (out / "PKG003_gameparts.csv").open("w", newline="", encoding="utf-8") as f:
        cols = ["gamepart_id","description","main_part","priority","protected","master_cid","cid_count","unique_cid_count","cid_first","cid_last","cid_order"]
        w=csv.DictWriter(f,fieldnames=cols); w.writeheader()
        for gp in gameparts: w.writerow({k:gp[k] for k in cols})
    with (out / "PKG003_physical_files.csv").open("w", newline="", encoding="utf-8") as f:
        cols = ["sis_part","package","vendor","file_index","target","basename","size_bytes","sha1","sha256","sha1_matches_controller","is_archive_payload","is_executable_payload"]
        w=csv.DictWriter(f,fieldnames=cols); w.writeheader(); w.writerows(physical)
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path); p.add_argument("--out",type=Path,default=Path("pkg003_output"))
    a=p.parse_args(); r=build_mapping(a.input,a.out)
    print(f"PKG-003: {r['sis_file_payloads']} files; {r['controller_sha1_verified']}/{r['controller_sha1_total']} SHA-1 verified; {r['gameparts']} GameParts; {r['cid_unique']} unique CIDs; {r['archive_payload_count']} archives")
    return 0 if r["all_controller_sha1_verified"] else 2
if __name__=="__main__": raise SystemExit(main())
