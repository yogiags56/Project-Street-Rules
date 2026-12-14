import struct
import zlib

from tools.recovered.asphalt3_sisx_extractor import array_values, decompress, field


def sis_field(kind, value):
    return struct.pack("<II", kind, len(value)) + value + b"\x00" * (-len(value) % 4)


def test_field_length_and_alignment():
    blob = sis_field(1, b"abc") + sis_field(9, struct.pack("<I", 0x2000AFE3))
    first = field(blob, 0, len(blob))
    assert first[:4] == (1, 3, 8, 11)
    assert first[4] == 12
    second = field(blob, first[4], len(blob))
    assert second[0] == 9
    assert struct.unpack_from("<I", blob, second[2])[0] == 0x2000AFE3


def test_array_values_omit_repeated_type_id():
    values = [b"alpha", b"beta"]
    body = struct.pack("<I", 1)
    for value in values:
        body += struct.pack("<I", len(value)) + value + b"\x00" * (-len(value) % 4)
    blob = sis_field(2, body)
    assert array_values(blob, field(blob, 0, len(blob))) == values


def test_compressed_field_checks_declared_size():
    raw = b"SISX parser test payload" * 4
    blob = sis_field(3, struct.pack("<IQ", 1, len(raw)) + zlib.compress(raw))
    decoded, algorithm = decompress(blob, field(blob, 0, len(blob)))
    assert algorithm == 1
    assert decoded == raw
