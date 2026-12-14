#!/usr/bin/env python3
"""Extract multipart N-Gage SISX packages and verify per-file SIS SHA-1 hashes.

Keep original SIS packages and extracted commercial game payloads local; do not
commit those binaries or assets to the public research repository.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, re, struct, zlib
from email import policy
from email.parser import BytesParser
from pathlib import Path

SIS_UID1 = 0x10201A7A

class SISFormatError(ValueError):
    pass

def field(data: bytes, offset: int, limit: int):
    if offset + 8 > limit:
        raise SISFormatError(f"truncated field at 0x{offset:x}")
    kind, word = struct.unpack_from("<II", data, offset)
    if word & 0x80000000:
        if offset + 12 > limit:
            raise SISFormatError("truncated extended field length")
        length = ((word & 0x7fffffff) << 32) | struct.unpack_from("<I", data, offset + 8)[0]
        start = offset + 12
    else:
        length, start = word, offset + 8
    end = start + length
    nxt = end + (-length % 4)
    if end > limit or nxt > limit + 3:
        raise SISFormatError(f"field {kind} at 0x{offset:x} exceeds parent")
    return kind, length, start, end, nxt

def fields(data: bytes, start: int, end: int):
    result, pos = [], start
    while pos + 8 <= end:
        item = field(data, pos, end)
        result.append(item)
        pos = item[4]
    if pos != end and any(data[pos:end]):
        raise SISFormatError(f"non-zero trailing bytes at 0x{pos:x}")
    return result

def one(items, kind):
    return next((x for x in items if x[0] == kind), None)

def array_values(data: bytes, item):
    if item is None:
        return []
    _, _, start, end, _ = item
    if start + 4 > end:
        raise SISFormatError("array missing element type")
    pos, values = start + 4, []
    while pos < end:
        if pos + 4 > end:
            raise SISFormatError("truncated array element length")
        length = struct.unpack_from("<I", data, pos)[0]
        begin, finish = pos + 4, pos + 4 + length
        if finish > end:
            raise SISFormatError("array element exceeds parent")
        values.append(data[begin:finish])
        pos = finish + (-length % 4)
    if pos != end:
        raise SISFormatError("array alignment mismatch")
    return values

def string_value(data: bytes, item):
    return data[item[2]:item[3]].decode("utf-16le", "replace").rstrip("\x00") if item else ""

def decompress(data: bytes, item):
    if item is None:
        raise SISFormatError("missing SISCompressed field")
    _, _, start, end, _ = item
    if end - start < 12:
        raise SISFormatError("short SISCompressed header")
    algorithm = struct.unpack_from("<I", data, start)[0]
    expected = struct.unpack_from("<Q", data, start + 4)[0]
    payload = data[start + 12:end]
    if algorithm == 0:
        raw = payload
    elif algorithm == 1:
        try:
            raw = zlib.decompress(payload)
        except zlib.error:
            raw = zlib.decompress(payload, -15)
    else:
        raise SISFormatError(f"unsupported compression algorithm {algorithm}")
    if len(raw) != expected:
        raise SISFormatError(f"decompressed size {len(raw)} != declared {expected}")
    return raw, algorithm

def parse_description(value: bytes, index: int):
    if len(value) < 28:
        raise SISFormatError("short SISFileDescription")
    stop, pos, nested = len(value) - 28, 0, []
    while pos + 8 <= stop:
        item = field(value, pos, stop)
        nested.append(item)
        pos = item[4]
    strings = [x for x in nested if x[0] == 1]
    target = string_value(value, strings[0]) if strings else ""
    mime = string_value(value, strings[1]) if len(strings) > 1 else ""
    hash_item = one(nested, 25)
    expected_sha1 = None
    if hash_item:
        payload = value[hash_item[2]:hash_item[3]]
        if len(payload) >= 12:
            blob_type, blob_len = struct.unpack_from("<II", payload, 4)
            if blob_type == 37 and 12 + blob_len <= len(payload):
                expected_sha1 = payload[12:12 + blob_len].hex()
    op, options, compressed_len, raw_len, file_index = struct.unpack("<IIQQI", value[-28:])
    return {"description_index": index, "target": target, "mime": mime,
            "operation": op, "operation_options": options,
            "compressed_length": compressed_len, "uncompressed_length": raw_len,
            "file_index": file_index, "expected_sha1": expected_sha1}

def parse_sis(data: bytes, label: str, out: Path):
    if len(data) < 24 or struct.unpack_from("<I", data)[0] != SIS_UID1:
        raise SISFormatError(f"{label}: not a Symbian SIS package")
    root = field(data, 16, len(data))
    if root[0] != 12:
        raise SISFormatError("root is not SISContents")
    root_fields = fields(data, root[2], root[3])
    controller, controller_alg = decompress(data, one(root_fields, 3))
    croot = field(controller, 0, len(controller))
    if croot[0] != 13:
        raise SISFormatError("compressed payload is not SISController")
    cfields = fields(controller, croot[2], croot[3])
    info = one(cfields, 14)
    ifields = fields(controller, info[2], info[3] - 2)
    uid = one(ifields, 9)
    vendor = next((x for x in ifields if x[0] == 1), None)
    name_arrays = [x for x in ifields if x[0] == 2]
    names = array_values(controller, name_arrays[0]) if name_arrays else []
    package_name = names[0].decode("utf-16le", "replace").rstrip("\x00") if names else ""
    install = one(cfields, 28)
    install_fields = fields(controller, install[2], install[3])
    descriptions = [parse_description(v, i) for i, v in enumerate(array_values(controller, one(install_fields, 2)))]
    by_index = {d["file_index"]: d for d in descriptions}
    data_field = one(root_fields, 30)
    data_fields = fields(data, data_field[2], data_field[3])
    units = array_values(data, one(data_fields, 2))
    out.mkdir(parents=True, exist_ok=True)
    extracted = []
    for unit_index, unit in enumerate(units):
        unit_array = field(unit, 0, len(unit))
        if unit_array[0] != 2:
            raise SISFormatError("SISDataUnit does not contain SISArray")
        for file_index, entry in enumerate(array_values(unit, unit_array)):
            compressed = field(entry, 0, len(entry))
            if compressed[0] != 3:
                raise SISFormatError(f"file data {file_index} lacks SISCompressed")
            raw, algorithm = decompress(entry, compressed)
            desc = by_index.get(file_index, {})
            target = desc.get("target", "")
            base = target.replace("\\", "/").split("/")[-1]
            base = re.sub(r"[^A-Za-z0-9._-]+", "_", base) or f"file_{file_index:04d}.bin"
            destination = out / f"unit{unit_index}_{file_index:04d}_{base}"
            destination.write_bytes(raw)
            sha1 = hashlib.sha1(raw).hexdigest()
            extracted.append({
                "unit_index": unit_index, "file_index": file_index, "target": target,
                "mime": desc.get("mime", ""), "operation": desc.get("operation"),
                "compressed_length_declared": desc.get("compressed_length"),
                "uncompressed_length_declared": desc.get("uncompressed_length"),
                "actual_size": len(raw), "compression_algorithm": algorithm,
                "sha1": sha1,
                "sha1_matches_controller": sha1 == desc.get("expected_sha1") if desc.get("expected_sha1") else None,
                "sha256": hashlib.sha256(raw).hexdigest(), "local_path": str(destination)})
    result = {
        "source": label, "source_size": len(data),
        "sis_uid3": f"0x{struct.unpack_from('<I', data, 8)[0]:08x}",
        "package_uid": f"0x{struct.unpack_from('<I', controller, uid[2])[0]:08x}" if uid else None,
        "package_name": package_name, "vendor": string_value(controller, vendor),
        "controller_uncompressed_size": len(controller), "controller_compression_algorithm": controller_alg,
        "file_descriptions": len(descriptions), "data_units": len(units),
        "files_extracted": len(extracted),
        "sha1_verified": sum(x["sha1_matches_controller"] is True for x in extracted),
        "descriptions": descriptions, "extracted_files": extracted}
    (out / "inventory.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result

def extract_multipart(path: Path, out: Path):
    message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    if not message.is_multipart():
        raise SISFormatError("input is not a multipart N-Gage package")
    results = []
    for part in message.iter_parts():
        if part.get_content_type().lower() == "application/sis":
            payload = part.get_payload(decode=True) or b""
            results.append(parse_sis(payload, f"{path.name}: SIS part {len(results) + 1}", out / f"part{len(results) + 1}"))
    if not results:
        raise SISFormatError("no application/sis parts found")
    return results

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="multipart .n-gage or standalone .sis")
    parser.add_argument("--out", type=Path, default=Path("sis_extracted"))
    args = parser.parse_args()
    raw = args.input.read_bytes()
    results = extract_multipart(args.input, args.out) if raw.startswith(b"Content-Type: multipart/") else [parse_sis(raw, args.input.name, args.out)]
    rows = []
    for result in results:
        print(f"{result['package_name']} ({result['vendor']}): {result['files_extracted']} files; SHA-1 verified {result['sha1_verified']}/{result['files_extracted']}")
        for item in result["extracted_files"]:
            rows.append({"package": result["package_name"], "vendor": result["vendor"], **item})
    if rows:
        with (args.out / "file_manifest.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
