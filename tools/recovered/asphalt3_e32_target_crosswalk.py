#!/usr/bin/env python3
"""Export byte-level crosswalks for documented Asphalt 3 E32 research targets.

Read-only. Uses the verified code file-offset/VA pair from the E32 header.
This does not disassemble ARM instructions or establish function boundaries.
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
    "entry_point": 0xEA2A8,
    "stage4d3n_allocator_candidate": 0xCD168,
    "stage4d3n_transform_candidate_a": 0x59500,
    "stage4d3n_transform_candidate_b": 0xF247C,
    "stage4d3n_tree_list_candidate": 0x5967C,
}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("e32_image", type=Path)
    ap.add_argument("--words", type=int, default=8,
                    help="number of little-endian 32-bit words to include (default: 8)")
    ap.add_argument("--json", type=Path)
    args = ap.parse_args()
    if not 1 <= args.words <= 64:
        ap.error("--words must be between 1 and 64")

    blob = args.e32_image.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if len(blob) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise SystemExit("Input identity mismatch; refusing to apply the documented map")
    if blob[0x10:0x14] != b"EPOC":
        raise SystemExit("Input does not contain the EPOC marker")

    rows = []
    for label, va in TARGETS.items():
        relative = va - CODE_VA_BASE
        if relative < 0 or relative + args.words * 4 > CODE_SIZE:
            raise SystemExit("Target outside verified code range: " + label)
        file_offset = CODE_FILE_OFFSET + relative
        words = struct.unpack_from("<" + "I" * args.words, blob, file_offset)
        rows.append({
            "label": label,
            "virtual_address": "0x%08X" % va,
            "file_offset": "0x%08X" % file_offset,
            "raw_bytes_hex": blob[file_offset:file_offset + args.words * 4].hex(),
            "little_endian_words": ["0x%08X" % word for word in words],
        })

    result = {
        "input": {"size": len(blob), "sha256": digest},
        "mapping": {
            "code_file_offset": "0x%X" % CODE_FILE_OFFSET,
            "code_virtual_base": "0x%X" % CODE_VA_BASE,
            "code_size": "0x%X" % CODE_SIZE,
            "formula": "file_offset = code_file_offset + (VA - code_virtual_base)",
        },
        "word_count": args.words,
        "targets": rows,
        "limitations": [
            "Raw words are not a disassembly.",
            "This script does not infer ARM/Thumb state, function boundaries, or semantics.",
            "The documented target labels are research hypotheses, not proven function names.",
        ],
    }
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.json:
        args.json.write_text(rendered + "\n", encoding="utf-8")

if __name__ == "__main__":
    main()
