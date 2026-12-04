#!/usr/bin/env python3
"""Candidate ARM-state BL cross-reference scanner for the verified E32 code range.

This is a linear word scan, not a disassembler. Results are candidate xrefs:
embedded data and literal pools can produce false positives. Confirm each hit
in Ghidra Listing and inspect the surrounding control-flow/function boundary.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

EXPECTED_SIZE = 1_505_312
EXPECTED_SHA256 = "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
CODE_FILE_OFFSET = 0x9C
CODE_VA_BASE = 0x8000
CODE_SIZE = 0x160C30
TARGETS = {
    0x59500: "stage4d3n_transform_candidate",
    0x5967C: "stage4d3n_tree_lookup_update_candidate",
    0x59764: "stage4d3n_tree_update_helper_candidate",
    0x59AE4: "tree_update_helper_subroutine_candidate",
    0x59C6C: "tree_update_helper_subroutine_candidate",
    0x59EB4: "tree_node_helper_candidate",
    0x59EBC: "tree_node_helper_candidate",
    0x59EE4: "tree_node_helper_candidate",
    0xCD168: "allocation_wrapper_candidate",
    0xF247C: "libc_import_veneer_ordinal_401",
    0xF258C: "libc_import_veneer_ordinal_350",
    0xF25CC: "libc_import_veneer_ordinal_361",
}

def signed24(value):
    return value - (1 << 24) if value & 0x800000 else value

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("e32_image", type=Path)
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    blob = args.e32_image.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if len(blob) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit("Input identity mismatch; refusing documented address map")
    if blob[0x10:0x14] != b"EPOC":
        raise SystemExit("Missing EPOC marker")

    hits = {target: [] for target in TARGETS}
    scanned = 0
    for rel in range(0, CODE_SIZE - 3, 4):
        word = struct.unpack_from("<I", blob, CODE_FILE_OFFSET + rel)[0]
        scanned += 1
        # ARM B/BL: cond[31:28], 101[27:25], L[24], imm24[23:0]
        if (word & 0x0E000000) != 0x0A000000 or not (word & 0x01000000):
            continue
        site = CODE_VA_BASE + rel
        target = (site + 8 + (signed24(word & 0x00FFFFFF) << 2)) & 0xFFFFFFFF
        if target in hits:
            hits[target].append({
                "callsite_va": "0x%08X" % site,
                "callsite_file_offset": "0x%08X" % (CODE_FILE_OFFSET + rel),
                "instruction": "0x%08X" % word,
                "target_va": "0x%08X" % target,
                "classification": "candidate_linear_scan_hit",
            })

    records = []
    for target, label in TARGETS.items():
        records.append({
            "target_va": "0x%08X" % target,
            "label": label,
            "candidate_reference_count": len(hits[target]),
            "candidate_references": hits[target],
        })
    result = {
        "input": {"size": len(blob), "sha256": digest},
        "scan": {
            "range_va": ["0x%08X" % CODE_VA_BASE, "0x%08X" % (CODE_VA_BASE + CODE_SIZE)],
            "word_count": scanned,
            "alignment": 4,
            "instruction_filter": "ARM B/BL class with link bit set",
        },
        "targets": records,
        "limitations": [
            "Linear scan includes all words in the code segment and can encounter literal pools or embedded data.",
            "A matching bit pattern is not proof that the word is executed as an instruction.",
            "No function boundaries, ARM/Thumb mode, CFG, or Ghidra references are inferred.",
            "Confirm hits in Ghidra Listing and compare surrounding disassembly before promoting them.",
        ],
    }
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.json:
        args.json.write_text(rendered + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
