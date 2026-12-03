#!/usr/bin/env python3
"""Read-only E32 layout audit for the Asphalt 3 executable.

Checks header-derived file ranges against the currently documented baseline.
It does not apply relocations or claim to emulate the Symbian loader.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

EXPECTED = {
    "file_size": 1_505_312,
    "sha256": "7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c",
    "code_offset": 0x9C,
    "code_base": 0x8000,
    "code_size": 0x160C30,
    "data_offset": 0x160CCC,
    "data_base": 0x400000,
    "data_size": 0xA9B8,
    "bss_size": 0x674,
    "code_reloc_offset": 0x16BE9C,
    "data_reloc_offset": 0x16F7EC,
}

FIELDS = {
    "code_size": 0x30,
    "data_size": 0x34,
    "bss_size": 0x38,
    "entry_point": 0x48,
    "code_base": 0x4C,
    "data_base": 0x50,
    "dll_ref_count": 0x54,
    "export_dir_offset": 0x58,
    "export_dir_count": 0x5C,
    "text_size": 0x60,
    "code_offset": 0x64,
    "data_offset": 0x68,
    "import_offset": 0x6C,
    "code_reloc_offset": 0x70,
    "data_reloc_offset": 0x74,
}

def u32(blob, offset):
    if offset < 0 or offset + 4 > len(blob):
        raise ValueError("header field outside file at 0x%x" % offset)
    return struct.unpack_from("<I", blob, offset)[0]

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("e32_image", type=Path)
    parser.add_argument("--json", type=Path, help="write machine-readable audit")
    args = parser.parse_args()

    blob = args.e32_image.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    if len(blob) < 0x78 or blob[0x10:0x14] != b"EPOC":
        raise SystemExit("FAIL: input is not a sufficiently large E32/EPOC image")

    actual = {name: u32(blob, offset) for name, offset in FIELDS.items()}
    actual["file_size"] = len(blob)
    actual["sha256"] = digest

    checks = []
    def check(name, condition, detail):
        checks.append({"name": name, "ok": bool(condition), "detail": detail})

    for key in ("file_size", "sha256") + tuple(FIELDS.keys()):
        if key in EXPECTED:
            check("baseline." + key, actual[key] == EXPECTED[key],
                  "expected %s; observed %s" % (EXPECTED[key], actual[key]))

    code_start = actual["code_offset"]
    code_end = code_start + actual["code_size"]
    data_start = actual["data_offset"]
    data_end = data_start + actual["data_size"]
    bss_end_va = actual["data_base"] + actual["data_size"] + EXPECTED["bss_size"]

    check("code.range_in_file", code_start <= code_end <= len(blob),
          "[0x%x, 0x%x) file range" % (code_start, code_end))
    check("data.range_in_file", data_start <= data_end <= len(blob),
          "[0x%x, 0x%x) file range" % (data_start, data_end))
    check("code_data.file_contiguous",
          code_end == data_start,
          "code end 0x%x; data start 0x%x" % (code_end, data_start))
    check("code_data.va_nonoverlap",
          actual["code_base"] + actual["code_size"] <= actual["data_base"],
          "code VA end 0x%x; data VA start 0x%x" %
          (actual["code_base"] + actual["code_size"], actual["data_base"]))

    relocation_ranges = {}
    for label in ("code_reloc_offset", "data_reloc_offset"):
        offset = actual[label]
        if offset + 8 <= len(blob):
            payload_size, declared_count = struct.unpack_from("<II", blob, offset)
            end = offset + 8 + payload_size
            valid = end <= len(blob)
            relocation_ranges[label] = {
                "offset": offset, "payload_size": payload_size,
                "declared_count": declared_count, "end": end, "in_file": valid
            }
            check(label + ".header_in_file", valid,
                  "table [0x%x, 0x%x), declared entries %d" %
                  (offset, end, declared_count))
        else:
            relocation_ranges[label] = {"offset": offset, "in_file": False}
            check(label + ".header_in_file", False,
                  "relocation header extends beyond file")

    result = {
        "input": {"path": str(args.e32_image), "size": len(blob), "sha256": digest},
        "header": actual,
        "derived": {
            "code_file_range": [code_start, code_end],
            "data_file_range": [data_start, data_end],
            "code_va_range": [actual["code_base"], actual["code_base"] + actual["code_size"]],
            "data_va_range": [actual["data_base"], actual["data_base"] + actual["data_size"]],
            "data_bss_va_end_using_documented_bss_size": bss_end_va,
        },
        "relocations": relocation_ranges,
        "checks": checks,
        "summary": {
            "passed": sum(1 for item in checks if item["ok"]),
            "failed": sum(1 for item in checks if not item["ok"]),
        },
        "limitations": [
            "This is a static range/header audit, not a Symbian loader.",
            "Relocation entries are not applied or semantically decoded here.",
            "ARM/Thumb state, function boundaries, and import symbol identities remain separate analysis tasks.",
            "A baseline mismatch requires investigation; it must not be silently normalized."
        ]
    }

    rendered = json.dumps(result, indent=2, sort_keys=True)
    print(rendered)
    if args.json:
        args.json.write_text(rendered + "\n", encoding="utf-8")
    raise SystemExit(1 if result["summary"]["failed"] else 0)

if __name__ == "__main__":
    main()
