#!/usr/bin/env python3
"""Verify selected red-black-tree insertion/rebalance fingerprints in Asphalt 3."""
import argparse, hashlib, json, struct
from pathlib import Path
EXPECTED_SIZE = 1_505_312
EXPECTED_SHA256 = "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c"
CODE_FILE = 0x9C
CODE_BASE = 0x8000
CODE_SIZE = 0x160C30
WORDS = {
    0x59AE4: 0xE1A0C00D, 0x59B38: 0xE3A00020, 0x59B48: 0xE1A01007,
    0x59B90: 0xE5854008, 0x59C18: 0xE585400C, 0x59C34: 0xE5805000,
    0x59C3C: 0xE5843008, 0x59C40: 0xE584300C, 0x59C50: 0xEBFF25BD,
    0x59C5C: 0xE5863004, 0x59C60: 0xE5884000,
    0x2334C: 0xE1A0C00D, 0x23368: 0xE5C03000, 0x23390: 0xE5921004,
    0x233AC: 0xE5D30000, 0x233B4: 0x05C26000, 0x23490: 0xE5952000,
    0x23494: 0xE3A03001, 0x23498: 0xE5C23000,
    0x234A0: 0xE5902008, 0x234A8: 0xE5803008, 0x234B0: 0x15830004,
    0x234E4: 0xE582000C, 0x234E8: 0xE5802004,
    0x234F0: 0xE590200C, 0x234F8: 0xE580300C,
    0x23534: 0xE5820008, 0x23538: 0xE5802004, 0x2353C: 0xE12FFF1E,
}
CALLS = {
    0x597AC: 0x59C6C, 0x597F8: 0x59AE4, 0x5985C: 0x59AE4,
    0x598AC: 0x59AE4, 0x598D0: 0x59AE4, 0x59934: 0x59AE4,
    0x59948: 0x59C6C, 0x599CC: 0x59AE4, 0x599F0: 0x59AE4,
    0x59A44: 0x59EB4, 0x59A60: 0x59EE4, 0x59A84: 0x59AE4,
    0x59AA8: 0x59AE4, 0x59ACC: 0x59C6C, 0x59D04: 0x59AE4,
    0x59D68: 0x59AE4, 0x59C50: 0x2334C,
}
def file_offset(va):
    return CODE_FILE + (va - CODE_BASE)
def read_u32(data, va):
    if va < CODE_BASE or va + 4 > CODE_BASE + CODE_SIZE:
        raise ValueError("VA outside code segment: 0x%X" % va)
    return struct.unpack_from("<I", data, file_offset(va))[0]
def decode_bl_target(va, word):
    if (word & 0x0F000000) != 0x0B000000:
        raise ValueError("not ARM BL at 0x%X" % va)
    imm = word & 0xFFFFFF
    if imm & 0x800000:
        imm -= 1 << 24
    return (va + 8 + (imm << 2)) & 0xFFFFFFFF
def analyze(path):
    data = Path(path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
        raise ValueError("Executable identity mismatch")
    words = {("0x%08X" % va): {"expected": "0x%08X" % expected,
             "actual": "0x%08X" % read_u32(data, va),
             "match": read_u32(data, va) == expected} for va, expected in WORDS.items()}
    calls = {("0x%08X" % va): {"target": "0x%08X" % decode_bl_target(va, read_u32(data, va)),
             "expected": "0x%08X" % target,
             "match": decode_bl_target(va, read_u32(data, va)) == target}
             for va, target in CALLS.items()}
    return {
        "input": {"size": len(data), "sha256": digest},
        "node_layout_hypothesis": {"size": 32, "offsets": {
            "color_or_state_byte": "0x00", "parent": "0x04",
            "left": "0x08", "right": "0x0C", "key_and_payload": "0x10..0x1F"}},
        "checks": {
            "word_fingerprints_passed": sum(x["match"] for x in words.values()),
            "word_fingerprints_total": len(words),
            "call_targets_passed": sum(x["match"] for x in calls.values()),
            "call_targets_total": len(calls),
            "all_pass": all(x["match"] for x in words.values()) and all(x["match"] for x in calls.values())},
        "word_fingerprints": words, "call_targets": calls,
        "interpretation": {
            "tree_family": "red-black tree insertion fix-up (high-confidence structural inference)",
            "color_convention_hypothesis": {"0": "red", "1": "black"},
            "rotation_helpers": ["0x234A0", "0x234F0"],
            "rebalance_entry": "0x2334C", "insert_helper": "0x59AE4"},
        "limitations": [
            "Static ARM-state instruction fingerprints only; no runtime mutation test.",
            "Color convention is inferred from control flow and root recoloring.",
            "The exact semantics of the four 32-bit words at node offset +0x10 remain unresolved.",
            "This is not a Ghidra-generated CFG or function database."]}
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("executable")
    ap.add_argument("--json")
    args = ap.parse_args()
    result = analyze(args.executable)
    rendered = json.dumps(result, indent=2)
    print(rendered)
    if args.json:
        Path(args.json).write_text(rendered + "\n", encoding="utf-8")
    raise SystemExit(0 if result["checks"]["all_pass"] else 1)
if __name__ == "__main__":
    main()
