#!/usr/bin/env python3
"""Audit SIS v9.x package metadata without publishing extracted game payloads."""
from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import struct
from email import policy
from email.parser import BytesParser
from pathlib import Path

try:
    from .asphalt3_sisx_extractor import field, fields, one, array_values, decompress, string_value
except ImportError:  # direct execution from this directory
    from asphalt3_sisx_extractor import field, fields, one, array_values, decompress, string_value


def field_offsets(data: bytes, start: int, end: int):
    result = []
    pos = start
    while pos + 8 <= end:
        item = field(data, pos, end)
        result.append((pos, item))
        pos = item[4]
    if pos != end and any(data[pos:end]):
        raise ValueError(f"unexpected trailing bytes at 0x{pos:x}")
    return result


def crc16_ccitt(data: bytes) -> int:
    """Symbian SIS CRC-16/CCITT, initial value zero."""
    return binascii.crc_hqx(data, 0)


def decode_version(data: bytes, item):
    if item is None:
        return None
    return list(struct.unpack("<iii", data[item[2]:item[3]]))


def decode_datetime(data: bytes, item):
    if item is None:
        return None
    children = fields(data, item[2], item[3])
    date = one(children, 6)
    time = one(children, 7)
    if date is None or time is None:
        return {"raw": data[item[2]:item[3]].hex()}
    year, month, day = struct.unpack("<HBB", data[date[2]:date[3]])
    hour, minute, second = data[time[2]:time[3]]
    return {
        "date": f"{year:04d}-{month:02d}-{day:02d}",
        "time": f"{hour:02d}:{minute:02d}:{second:02d}",
        "note": "SISInfo creation timestamp; not a secure signing timestamp",
    }


def decode_dependency(raw: bytes):
    children = fields(raw, 0, len(raw))
    uid_field = one(children, 9)
    version_range = one(children, 5)
    names_field = one(children, 2)
    result = {
        "uid": f"0x{struct.unpack_from('<I', raw, uid_field[2])[0]:08X}" if uid_field else None,
        "names": [v.decode("utf-16le", "replace").rstrip("\x00")
                  for v in array_values(raw, names_field)] if names_field else [],
        "from_version": None,
        "to_version": None,
    }
    if version_range:
        versions = fields(raw, version_range[2], version_range[3])
        from_version = one(versions, 4)
        to_version = next((x for x in versions if x[0] == 4 and x != from_version), None)
        result["from_version"] = decode_version(raw, from_version)
        result["to_version"] = decode_version(raw, to_version)
    return result


def decode_prerequisites(data: bytes, item):
    if item is None:
        return {"target_devices": [], "dependencies": []}
    children = fields(data, item[2], item[3])
    arrays = [x for x in children if x[0] == 2]
    target = array_values(data, arrays[0]) if arrays else []
    dependencies = array_values(data, arrays[1]) if len(arrays) > 1 else []
    return {
        "target_devices": [decode_dependency(x) for x in target],
        "dependencies": [decode_dependency(x) for x in dependencies],
    }


def decode_controller(sis: bytes):
    if len(sis) < 24 or struct.unpack_from("<I", sis)[0] != 0x10201A7A:
        raise ValueError("not a Symbian SIS v9.x package")
    root = field(sis, 16, len(sis))
    if root[0] != 12:
        raise ValueError("root field is not SISContents")
    root_fields = fields(sis, root[2], root[3])
    root_offsets = field_offsets(sis, root[2], root[3])
    root_starts = {x[1][0]: x[0] for x in root_offsets}
    compressed_controller = one(root_fields, 3)
    controller, compression = decompress(sis, compressed_controller)
    controller_root = field(controller, 0, len(controller))
    if controller_root[0] != 13:
        raise ValueError("compressed field does not contain SISController")
    controller_fields = fields(controller, controller_root[2], controller_root[3])
    offsets = field_offsets(controller, controller_root[2], controller_root[3])

    info = one(controller_fields, 14)
    if info is None or info[3] - info[2] < 2:
        raise ValueError("SISInfo is missing or truncated")
    info_fields = fields(controller, info[2], info[3] - 2)
    uid = one(info_fields, 9)
    vendor = one(info_fields, 1)
    name_arrays = [x for x in info_fields if x[0] == 2]
    names = array_values(controller, name_arrays[0]) if name_arrays else []
    vendor_names = array_values(controller, name_arrays[1]) if len(name_arrays) > 1 else []
    version = one(info_fields, 4)
    creation = one(info_fields, 8)
    install_type = controller[info[3] - 2]
    install_flags = controller[info[3] - 1]

    languages_field = one(controller_fields, 15)
    languages = []
    if languages_field:
        language_array = one(fields(controller, languages_field[2], languages_field[3]), 2)
        if language_array:
            languages = [struct.unpack("<I", v)[0] for v in array_values(controller, language_array)]

    options_field = one(controller_fields, 16)
    options = []
    if options_field:
        option_array = one(fields(controller, options_field[2], options_field[3]), 2)
        if option_array:
            options = array_values(controller, option_array)

    install_block = one(controller_fields, 28)
    install_fields = fields(controller, install_block[2], install_block[3]) if install_block else []
    file_array = one(install_fields, 2)
    file_descriptions = array_values(controller, file_array) if file_array else []
    data_index_field = one(controller_fields, 40)
    data_index = struct.unpack_from("<I", controller, data_index_field[2])[0] if data_index_field else None

    checksum_results = {}
    for label, field_type, checksum_type in (
        ("controller", 3, 34), ("data", 30, 35)
    ):
        item = one(root_fields, field_type)
        checksum = one(root_fields, checksum_type)
        if item and checksum:
            expected = struct.unpack_from("<H", sis, checksum[2])[0]
            start = root_starts[field_type]
            actual = crc16_ccitt(sis[start:item[4]])
            checksum_results[label] = {
                "stored": f"0x{expected:04X}",
                "calculated": f"0x{actual:04X}",
                "matches": expected == actual,
            }

    signatures = []
    signature_offsets = [(pos, item) for pos, item in offsets if item[0] == 39]
    for pos, item in signature_offsets:
        signature_fields = fields(controller, item[2], item[3])
        signature_array = one(signature_fields, 2)
        cert_field = one(signature_fields, 22)
        cert_der = None
        if cert_field:
            cert_blob = one(fields(controller, cert_field[2], cert_field[3]), 37)
            if cert_blob:
                cert_der = controller[cert_blob[2]:cert_blob[3]]
        signatures.append({
            "controller_offset": pos,
            "certificate_der_size": len(cert_der) if cert_der else None,
            "certificate_sha256": hashlib.sha256(cert_der).hexdigest() if cert_der else None,
            "signature_count": len(array_values(controller, signature_array)) if signature_array else 0,
            "signature_scope_bytes": pos - (offsets[0][0] if offsets else 0),
        })

    header_uid3 = struct.unpack_from("<I", sis, 8)[0]
    controller_uid = struct.unpack_from("<I", controller, uid[2])[0] if uid else None
    return {
        "sis_uid1": f"0x{struct.unpack_from('<I', sis)[0]:08X}",
        "sis_uid3": f"0x{header_uid3:08X}",
        "controller_uid": f"0x{controller_uid:08X}" if controller_uid is not None else None,
        "header_controller_uid_match": header_uid3 == controller_uid,
        "package_name": names[0].decode("utf-16le", "replace").rstrip("\x00") if names else "",
        "vendor_unique_name": string_value(controller, vendor),
        "localized_vendor_names": [v.decode("utf-16le", "replace").rstrip("\x00") for v in vendor_names],
        "version": decode_version(controller, version),
        "creation_time": decode_datetime(controller, creation),
        "install_type": install_type,
        "install_type_name": {0: "installation", 1: "augmentation", 2: "partial_upgrade",
                              3: "preinstalled_app", 4: "preinstalled_patch"}.get(install_type, "unknown"),
        "install_flags": install_flags,
        "supported_language_ids": languages,
        "supported_option_count": len(options),
        "prerequisites": decode_prerequisites(controller, one(controller_fields, 17)),
        "property_count": len(array_values(controller, one(fields(controller, one(controller_fields, 19)[2],
                                                                 one(controller_fields, 19)[3]), 2)))
                         if one(controller_fields, 19) else 0,
        "file_description_count": len(file_descriptions),
        "data_index": data_index,
        "controller_compression_algorithm": compression,
        "controller_uncompressed_size": len(controller),
        "root_checksums": checksum_results,
        "signature_chains": signatures,
    }


def audit_container(path: Path):
    message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    if not message.is_multipart():
        raise ValueError("input is not a multipart N-Gage container")
    result = {"input": path.name, "parts": []}
    sis_index = 0
    for part in message.iter_parts():
        content_type = part.get_content_type().lower()
        payload = part.get_payload(decode=True) or b""
        if content_type == "application/sis":
            sis_index += 1
            details = decode_controller(payload)
            details.update({"sis_part": sis_index, "sis_size": len(payload),
                            "sis_sha256": hashlib.sha256(payload).hexdigest()})
            result["parts"].append(details)
        elif content_type == "text/xml":
            result["retailer_metadata"] = {
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "xml": payload.decode("utf-8", "replace"),
            }
        else:
            result["other_parts"].append({"content_type": content_type, "size": len(payload)})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--json", type=Path, help="write full audit JSON")
    args = parser.parse_args()
    result = audit_container(args.input)
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.json:
        args.json.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
