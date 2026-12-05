#!/usr/bin/env python3
"""Verify selected tree-anchor lifecycle and recursive-cleanup fingerprints."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

EXPECTED_SIZE = 1_505_312
EXPECTED_SHA256 = "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
CODE_FILE = 0x9C
CODE_BASE = 0x8000
CODE_SIZE = 0x160C30
WORDS = {
    0x22840: 0xE1A0C00D, 0x22860: 0xE5803000,
    0x22868: 0xEB033F51, 0x22874: 0xE5853004,
    0x2287C: 0xEB000361, 0x228CC: 0xE1A0C00D,
    0x228E0: 0xE3530000, 0x228F0: 0xEB00000C,
    0x2290C: 0xE5834004, 0x22920: 0xE5854004,
    0x22928: 0xE1A0C00D, 0x22944: 0xE1A00006,
    0x2294C: 0xEBFFFFF5, 0x22954: 0xEB000231,
    0x22960: 0xEB000335, 0x22970: 0xEB02AA15,
    0x232A8: 0xE5903000, 0x232B0: 0xE5C32000,
    0x232BC: 0xE5903000, 0x232C8: 0xE583300C,
    0x23608: 0xE5903000, 0x23610: 0xE5C32000,
    0x2361C: 0xE5903000, 0x23628: 0xE583300C,
}
CALLS = {
    0x2287C: 0x23608, 0x228F0: 0x22928, 0x2294C: 0x22928,
    0x22954: 0x23220, 0x22960: 0x2363C,
    0x22970: 0xCD1CC, 0x22914: 0x23630,
}

def read_word(data, va):
    if va < CODE_BASE or va + 4 > CODE_BASE + CODE_SIZE:
        raise ValueError("VA outside documented code segment")
    return struct.unpack_from("<I", data, CODE_FILE + va - CODE_BASE)[0]

def bl_target(va, word):
    if (word & 0x0F000000) != 0x0B000000:
        raise ValueError("expected ARM BL at 0x%X" % va)
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF

def analyze(path):
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise ValueError("Executable identity mismatch")
    fingerprints = {
        "0x%08X" % va: {"expected": "0x%08X" % exp,
                         "actual": "0x%08X" % read_word(data, va),
                         "match": read_word(data, va) == exp}
        for va, exp in WORDS.items()
    }
    calls = {}
    for va, target in CALLS.items():
        actual = bl_target(va, read_word(data, va))
        calls["0x%08X" % va] = {
            "actual_target": "0x%08X" % actual,
            "expected_target": "0x%08X" % target,
            "match": actual == target,
        }
    return {
        "input": {"size": len(data), "sha256": digest},
        "fingerprints": fingerprints,
        "call_targets": calls,
        "checks": {
            "fingerprints_passed": sum(x["match"] for x in fingerprints.values()),
            "fingerprints_total": len(fingerprints),
            "call_targets_passed": sum(x["match"] for x in calls.values()),
            "call_targets_total": len(calls),
            "all_pass": all(x["match"] for x in fingerprints.values())
                        and all(x["match"] for x in calls.values()),
        },
        "scope": [
            "Static byte fingerprints only; no runtime destruction test.",
            "The recursive helper processes the right subtree recursively and iterates through the left chain.",
            "24-byte and 36-byte sentinel-like constructor paths are separate from the 32-byte GH-004 insertion-node allocation.",
            "No individual-node red-black deletion repair is inferred.",
        ],
    }

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("executable")
    ap.add_argument("--json")
    args = ap.parse_args()
    result = analyze(args.executable)
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.json:
        Path(args.json).write_text(rendered + "\\n", encoding="utf-8")
    raise SystemExit(0 if result["checks"]["all_pass"] else 1)

if __name__ == "__main__":
    main()
