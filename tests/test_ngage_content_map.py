import csv
import xml.etree.ElementTree as ET

from tools.recovered.asphalt3_ngage_content_map import build_report, parse_gameparts


def test_gamepart_cids_and_flags(tmp_path):
    xml = tmp_path / "metadata.xml"
    xml.write_text(
        '<GamePackageMetadata><GamePackage>'
        '<GameParts><GamePartID>163</GamePartID><MainPartFlag>0</MainPartFlag>'
        '<ProtectedFlag>0</ProtectedFlag><CID>cid:12321@content.nokia.com</CID>'
        '<CID>cid:12323@content.nokia.com</CID><CID>cid:12322@content.nokia.com</CID>'
        '</GameParts></GamePackage></GamePackageMetadata>',
        encoding="utf-8",
    )
    part = parse_gameparts(xml)[0]
    assert part["game_part_id"] == "163"
    assert part["cid_order"] == [12321, 12323, 12322]
    assert part["odd_then_even_order"] is True
    assert part["main_part"] is False
    assert part["protected"] is False


def test_manifest_is_reported_separately_from_cids(tmp_path):
    xml = tmp_path / "metadata.xml"
    xml.write_text(
        '<GamePackageMetadata><GamePackage><GameParts>'
        '<GamePartID>164</GamePartID><MainPartFlag>1</MainPartFlag>'
        '<ProtectedFlag>1</ProtectedFlag><CID>cid:12324@content.nokia.com</CID>'
        '</GameParts></GamePackage></GamePackageMetadata>',
        encoding="utf-8",
    )
    manifest = tmp_path / "manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=[
            "sis_part", "target", "size_bytes", "sha1", "sha1_verified", "sha256"
        ])
        writer.writeheader()
        writer.writerow({
            "sis_part": "2", "target": "!:\\sys\\bin\\game.exe",
            "size_bytes": "100", "sha1": "abc", "sha1_verified": "True",
            "sha256": "def",
        })
    report = build_report(xml, manifest)
    assert report["logical_cid_summary"]["unique"] == 1
    assert report["physical_sis_install_inventory"]["file_count"] == 1
    assert "not-established" in report["relationship_status"]
    assert report["logical_gameparts"][0]["main_part"] is True
