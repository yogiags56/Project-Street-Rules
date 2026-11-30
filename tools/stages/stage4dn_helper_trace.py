#!/usr/bin/env python3
"""Stage 4D-3N: verify allocator, byte-transform, and ordered-tree helper traces."""
from __future__ import annotations
import argparse, hashlib, json, struct
from pathlib import Path

EXPECTED_SHA256 = "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
EXPECTED_SIZE = 1_505_312
CODE_FILE_OFFSET = 0x9C
CODE_BASE = 0x8000

WORDS = {
    0xCD168: 0xE1A0C00D, 0xCD178: 0xEB009557, 0xCD17C: 0xE2504000,
    0xCD1A0: 0xE3710001, 0xCD1CC: 0xE1A0C00D, 0xCD1D8: 0xE3500000,
    0x59500: 0xE1A0C00D, 0x59518: 0xE7D50004, 0x5951C: 0xEB0263D6,
    0x59520: 0xE7C50004, 0x59528: 0xE1A00004, 0x5967C: 0xE1A0C00D,
    0x59694: 0xE5905000, 0x59698: 0xE5954004, 0x596A8: 0xE5940010,
    0x596AC: 0xE1A01006, 0x596B0: 0xEB0263B5, 0x596BC: 0xA5954008,
    0x596C0: 0xB594400C, 0x59754: 0xE51B002C, 0x59758: 0xE2800014,
}
CALLS = {
    0x590F0: 0x59500, 0x59174: 0x5967C, 0x5951C: 0xF247C,
    0x596B0: 0xF258C, 0x596EC: 0xF258C, 0x597D0: 0xF258C,
    0x59810: 0xF258C,
}
IMPORTS = {
    0xF26DC: ("libc{00010000}[10207369].dll", 221),
    0xF236C: ("drtaeabi{000a0000}.dll", 177),
    0xF25AC: ("drtaeabi{000a0000}.dll", 191),
    0xF240C: ("drtaeabi{000a0000}.dll", 184),
    0xF23BC: ("drtaeabi{000a0000}.dll", 182),
    0xF25A4: ("euser{000a0000}[100039e5].dll", 1955),
    0xF2574: ("libc{00010000}[10207369].dll", 98),
    0xF247C: ("libc{00010000}[10207369].dll", 401),
    0xF258C: ("libc{00010000}[10207369].dll", 350),
    0xF25CC: ("libc{00010000}[10207369].dll", 361),
    0xF2674: ("euser{000a0000}[100039e5].dll", 1953),
}

def file_offset(va: int) -> int:
    return CODE_FILE_OFFSET + (va - CODE_BASE)

def read_u32(data: bytes, va: int) -> int:
    off = file_offset(va)
    if off < 0 or off + 4 > len(data):
        raise ValueError(f"VA outside executable: 0x{va:X}")
    return struct.unpack_from("<I", data, off)[0]

def decode_bl_target(va: int, word: int) -> int:
    if (word & 0x0F000000) != 0x0B000000:
        raise ValueError(f"instruction at 0x{va:X} is not ARM BL")
    imm = word & 0x00FFFFFF
    if imm & 0x00800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF

def analyze(path: str | Path) -> dict:
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise ValueError(f"Unexpected executable identity: size={len(data)}, sha256={digest}")
    fingerprints = {f"0x{va:08X}": {"expected": f"0x{expected:08X}",
        "actual": f"0x{read_u32(data, va):08X}", "match": read_u32(data, va) == expected}
        for va, expected in WORDS.items()}
    calls = {}
    for va, target in CALLS.items():
        word = read_u32(data, va)
        actual = decode_bl_target(va, word)
        calls[f"0x{va:08X}"] = {"instruction": f"0x{word:08X}",
            "target": f"0x{actual:08X}", "expected_target": f"0x{target:08X}",
            "match": actual == target}
    imports = {}
    for va, (dll, ordinal) in IMPORTS.items():
        opcode = read_u32(data, va)
        actual_ordinal = read_u32(data, va + 4)
        imports[f"0x{va:08X}"] = {"dll": dll, "expected_ordinal": ordinal,
            "actual_ordinal": actual_ordinal, "veneer_match": opcode == 0xE51FF004,
            "ordinal_match": actual_ordinal == ordinal}
    return {
        "stage": "4D-3N", "input": {"size": len(data), "sha256": digest},
        "instruction_fingerprints": fingerprints, "direct_call_targets": calls,
        "import_thunks": imports,
        "findings": {
            "allocator_wrapper_0xCD168": [
                "Calls libc import ordinal 221 with the requested size in r0.",
                "On a non-null return, passes (pointer, 0, requested_size) to euser import ordinal 1955 before returning the pointer.",
                "On a null return, follows a distinct error/failure path through drtaeabi ordinals 177, 191, 184, and 182, then returns null.",
                "The exact imported API names and allocation ownership contract remain unresolved."
            ],
            "byte_transform_0x59500": [
                "Uses r1 as the byte-buffer pointer and obtains the iteration bound through libc import ordinal 361.",
                "Reads each byte, passes its value to libc import ordinal 401, and writes the returned byte back to the same position.",
                "This is an in-place, per-byte transform; the imported function's semantic name and intended encoding remain unresolved."
            ],
            "ordered_tree_helper_0x5967C": [
                "Starts from the auxiliary structure rooted through the pointer supplied at entry+0x14.",
                "Traverses node links at offsets +0x08 and +0x0C according to the sign of a comparison involving the node field at +0x10.",
                "The comparison is delegated to libc import ordinal 350.",
                "The path can invoke helper 0x59764 to update/link the structure and returns a pointer at candidate_node+0x14.",
                "Exact node type, key type, and three-word payload semantics remain unresolved."
            ]
        },
        "checks": {
            "all_instruction_fingerprints_match": all(x["match"] for x in fingerprints.values()),
            "all_direct_call_targets_match": all(x["match"] for x in calls.values()),
            "all_import_veneers_match": all(x["veneer_match"] for x in imports.values()),
            "all_import_ordinals_match": all(x["ordinal_match"] for x in imports.values())
        },
        "limitations": [
            "Imported ordinal names have not been resolved to source-level API names.",
            "No runtime execution or heap ownership experiment was performed.",
            "The ordered-tree interpretation is structural; class and node semantics remain unproven."
        ]
    }

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("executable")
    ap.add_argument("--json")
    args = ap.parse_args()
    result = analyze(args.executable)
    rendered = json.dumps(result, indent=2)
    if args.json:
        Path(args.json).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if all(result["checks"].values()) else 1

if __name__ == "__main__":
    raise SystemExit(main())
