#!/usr/bin/env python3
"""Map logical N-Gage GameParts separately from physical SIS install files.

This tool intentionally does not infer a CID-to-file relationship: the package
metadata lists CID references, while the SIS manifest lists installed files.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def child_text(parent, name: str, default: str = "") -> str:
    for child in parent:
        if local_name(child.tag) == name:
            return (child.text or "").strip()
    return default


def parse_gameparts(xml_path: Path) -> list[dict]:
    root = ET.parse(xml_path).getroot()
    result = []
    for node in root.iter():
        if local_name(node.tag) != "GameParts":
            continue
        cids = [((child.text or "").strip()) for child in node
                if local_name(child.tag) == "CID" and (child.text or "").strip()]
        numbers = []
        for cid in cids:
            match = re.fullmatch(r"cid:(\d+)@content\.nokia\.com", cid)
            if not match:
                raise ValueError(f"unrecognized CID value: {cid!r}")
            numbers.append(int(match.group(1)))
        result.append({
            "game_part_id": child_text(node, "GamePartID"),
            "description": child_text(node, "Description"),
            "main_part": child_text(node, "MainPartFlag") == "1",
            "priority": child_text(node, "Priority"),
            "protected": child_text(node, "ProtectedFlag") == "1",
            "master_cid": child_text(node, "MasterCID"),
            "cid_count": len(cids),
            "cid_unique_count": len(set(cids)),
            "cid_first": numbers[0] if numbers else None,
            "cid_last": numbers[-1] if numbers else None,
            "cid_min": min(numbers) if numbers else None,
            "cid_max": max(numbers) if numbers else None,
            "cid_order": numbers,
            "odd_then_even_order": (
                numbers == sorted(numbers[::2]) + sorted(numbers[1::2])
                and len(numbers) % 2 == 0
                and all(n % 2 == 1 for n in numbers[:len(numbers)//2])
                and all(n % 2 == 0 for n in numbers[len(numbers)//2:])
            ),
        })
    return result


def read_install_manifest(csv_path: Path) -> list[dict]:
    with csv_path.open(newline="", encoding="utf-8-sig") as handle:
        rows = list(csv.DictReader(handle))
    required = {"sis_part", "target", "size_bytes", "sha1", "sha1_verified", "sha256"}
    missing = required.difference(rows[0].keys() if rows else ())
    if missing:
        raise ValueError(f"manifest missing columns: {sorted(missing)}")
    for row in rows:
        row["size_bytes"] = int(row["size_bytes"])
        row["sha1_verified"] = row["sha1_verified"].strip().lower() == "true"
    return rows


def build_report(xml_path: Path, manifest_path: Path) -> dict:
    parts = parse_gameparts(xml_path)
    files = read_install_manifest(manifest_path)
    all_cids = [cid for part in parts for cid in part["cid_order"]]
    duplicate_cids = sorted(cid for cid, count in Counter(all_cids).items() if count > 1)
    numeric = sorted(all_cids)
    contiguous = bool(numeric) and numeric == list(range(numeric[0], numeric[-1] + 1))
    file_types = Counter(Path(row["target"].replace("\\", "/")).suffix.lower() or "[no extension]"
                         for row in files)
    return {
        "metadata_source": xml_path.name,
        "install_manifest_source": manifest_path.name,
        "logical_gameparts": parts,
        "logical_cid_summary": {
            "total": len(all_cids),
            "unique": len(set(all_cids)),
            "duplicates": duplicate_cids,
            "numeric_min": min(all_cids) if all_cids else None,
            "numeric_max": max(all_cids) if all_cids else None,
            "contiguous_numeric_range": contiguous,
            "all_parts_have_unique_cids": all(
                p["cid_count"] == p["cid_unique_count"] for p in parts
            ),
        },
        "physical_sis_install_inventory": {
            "file_count": len(files),
            "verified_sha1_count": sum(row["sha1_verified"] for row in files),
            "total_uncompressed_bytes": sum(row["size_bytes"] for row in files),
            "files_by_extension": dict(sorted(file_types.items())),
            "files": files,
        },
        "relationship_status": (
            "not-established: GamePackageMetadata CID references and SISFileDescription "
            "install targets are separate inventories; no explicit CID-to-file mapping "
            "was found in the inspected metadata"
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata_xml", type=Path)
    parser.add_argument("install_manifest_csv", type=Path)
    parser.add_argument("--json", type=Path, required=True)
    args = parser.parse_args()
    report = build_report(args.metadata_xml, args.install_manifest_csv)
    args.json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                         encoding="utf-8")
    summary = report["logical_cid_summary"]
    inventory = report["physical_sis_install_inventory"]
    print(f"GameParts: {len(report['logical_gameparts'])}; CIDs: "
          f"{summary['unique']}/{summary['total']} unique; "
          f"install files: {inventory['verified_sha1_count']}/{inventory['file_count']} "
          f"SHA-1 verified")
    print(report["relationship_status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
