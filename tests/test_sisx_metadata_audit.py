import binascii
import struct
from tools.recovered.asphalt3_sisx_metadata_audit import crc16_ccitt, decode_datetime, decode_version, field_offsets

def make_field(kind, payload):
    return struct.pack("<II", kind, len(payload)) + payload + b"\x00" * (-len(payload) % 4)

def test_crc16_ccitt_uses_zero_initial_value():
    assert crc16_ccitt(b"123456789") == 0x31C3
    assert crc16_ccitt(b"123456789") == binascii.crc_hqx(b"123456789", 0)

def test_field_offsets_respect_padding():
    blob = make_field(6, b"abcd") + make_field(7, b"xyz")
    found = field_offsets(blob, 0, len(blob))
    assert [pos for pos, _ in found] == [0, 12]
    assert [item[0] for _, item in found] == [6, 7]

def test_decode_version():
    blob = make_field(4, struct.pack("<iii", 1, 2, 7))
    item = field_offsets(blob, 0, len(blob))[0][1]
    assert decode_version(blob, item) == [1, 2, 7]

def test_decode_datetime():
    date = make_field(6, struct.pack("<HBB", 2008, 4, 9))
    time = make_field(7, bytes([20, 9, 0]))
    outer = make_field(8, date + time)
    item = field_offsets(outer, 0, len(outer))[0][1]
    assert decode_datetime(outer, item)["date"] == "2008-04-09"
    assert decode_datetime(outer, item)["time"] == "20:09:00"
