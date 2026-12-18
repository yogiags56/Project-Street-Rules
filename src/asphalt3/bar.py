#!/usr/bin/env python3
"""
Asphalt 3 N-Gage 2.0 BAR archive extractor.
Observed layout:
  u32le index_size, u32le data_size
  index records: NUL-terminated path + 1-byte flag + 3-byte big-endian offset
  data section starts at 8 + index_size.
"""
import argparse, os, re, struct, zlib, hashlib

def safe_relpath(name):
    name = name.replace("\\", "/").lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".", "..")]
    return "/".join(parts) if parts else "unnamed.bin"

def parse(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 8:
        raise ValueError("File is shorter than BAR header")
    index_size, data_size = struct.unpack_from("<II", data, 0)
    data_start = 8 + index_size
    if data_start + data_size != len(data):
        raise ValueError(
            f"Length mismatch: file={len(data)}, expected={data_start + data_size}"
        )
    entries, pos = [], 8
    while pos < data_start:
        end = data.find(b"\0", pos, data_start)
        if end < 0 or end + 5 > data_start:
            raise ValueError(f"Malformed index record at 0x{pos:x}")
        name = data[pos:end].decode("latin-1")
        flag = data[end + 1]
        offset = int.from_bytes(data[end + 2:end + 5], "big")
        entries.append((name, flag, offset))
        pos = end + 5
    offsets = [e[2] for e in entries]
    if any(a > b for a, b in zip(offsets, offsets[1:])):
        raise ValueError("Resource offsets are not monotonic")
    if offsets and offsets[-1] > data_size:
        raise ValueError("Resource offset exceeds data section")
    return data, data_start, data_size, entries

def decode_zlib_wrapper(raw):
    """Decode the observed [u32be uncompressed size][zlib 78 9c] wrapper.

    Return None when the entry is not this wrapper, is corrupt, or its decoded
    size disagrees with the prefix. This intentionally does not guess other
    compression formats.
    """
    if len(raw) < 6 or raw[4:6] != b"\x78\x9c":
        return None
    expected = int.from_bytes(raw[:4], "big")
    try:
        unpacked = zlib.decompress(raw[4:])
    except zlib.error:
        return None
    return unpacked if len(unpacked) == expected else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bar_file")
    ap.add_argument("-o", "--output", default="bar_extracted")
    ap.add_argument("--decompress", action="store_true",
                    help="Also decode the observed [u32be length][zlib stream] wrapper")
    args = ap.parse_args()
    data, data_start, data_size, entries = parse(args.bar_file)
    os.makedirs(args.output, exist_ok=True)
    decoded = 0
    for i, (name, flag, offset) in enumerate(entries):
        end = entries[i + 1][2] if i + 1 < len(entries) else data_size
        raw = data[data_start + offset:data_start + end]
        rel = safe_relpath(name)
        out = os.path.join(args.output, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            f.write(raw)
        if args.decompress:
            unpacked = decode_zlib_wrapper(raw)
            if unpacked is not None:
                with open(out + ".decoded", "wb") as f:
                    f.write(unpacked)
                decoded += 1
    print(f"Archive: {args.bar_file}")
    print(f"Entries: {len(entries)}")
    print(f"Index bytes: {len(data) and struct.unpack_from('<I', data, 0)[0]}")
    print(f"Data bytes: {data_size}")
    print(f"Extracted resources: {len(entries)}")
    print(f"Decoded zlib-wrapped resources: {decoded}")

if __name__ == "__main__":
    main()
