#!/usr/bin/env python3
"""Conservative static inspector for Symbian E32 images (Asphalt 3 study).

Reports fields whose offsets were observed in this executable. It does not
attempt to load, emulate, relocate, or execute the E32 image. Some header
fields remain intentionally unnamed where their exact E32 semantics have
not yet been validated against an authoritative structure definition.
"""
from __future__ import annotations
import argparse, hashlib, json, re, struct
from pathlib import Path

FIELDS = {
    "uid1": 0x00, "uid2": 0x04, "uid3": 0x08, "secure_id_or_checksum": 0x0c,
    "signature": 0x10, "header_word_0x18": 0x18,
    "code_size": 0x30, "data_size": 0x34, "heap_min": 0x38,
    "heap_max": 0x40, "stack_size": 0x44, "entry_point": 0x48,
    "code_base": 0x4c, "dll_ref_count": 0x54,
    "code_offset": 0x64, "data_offset": 0x68, "import_offset": 0x6c,
    "code_reloc_offset": 0x70, "data_reloc_offset": 0x74,
    "export_dir_offset": 0x7c, "export_dir_count_word": 0x84,
    "code_size_plus_or_flags": 0x88, "header_size_word": 0x98,
}

def inspect(path: Path) -> dict:
    b = path.read_bytes()
    if len(b) < 0x9c or b[0x10:0x14] != b'EPOC':
        raise ValueError('Not a recognized EPOC/E32 image (signature/header too short)')
    u32 = lambda off: struct.unpack_from('<I', b, off)[0]
    values = {name: u32(off) for name, off in FIELDS.items() if off + 4 <= len(b)}
    candidates = {k: v for k, v in values.items() if k.endswith('_offset')}
    bounds = {k: {"inside_file": v < len(b), "value_hex": hex(v)} for k, v in candidates.items()}
    ascii_strings = []
    for m in re.finditer(rb'[\\x20-\\x7e]{5,}', b):
        s = m.group().decode('ascii', 'replace')
        if any(x in s.lower() for x in ('.dll', '.bsp', '.bar', '.rle', '.obj', '.vobj', 'bitmap', 'sprite', 'texture')):
            ascii_strings.append({"offset": m.start(), "text": s[:240]})
    return {
        "file": path.name, "file_size": len(b), "sha256": hashlib.sha256(b).hexdigest(),
        "signature": b[0x10:0x14].decode('ascii'), "header_fields": values,
        "offset_checks": bounds, "resource_related_strings": ascii_strings,
        "limitations": [
            "Header labels at uncertain offsets are retained as neutral names.",
            "DLL import table and relocation records are not decoded by this tool.",
            "The code section contains mixed ARM/Thumb evidence; a single-mode disassembly is not authoritative.",
        ],
    }

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('e32_file', type=Path)
    ap.add_argument('-o', '--output', type=Path)
    a = ap.parse_args()
    result = inspect(a.e32_file)
    out = json.dumps(result, indent=2)
    if a.output: a.output.write_text(out + '\\n', encoding='utf-8')
    print(out)

if __name__ == "__main__": main()
