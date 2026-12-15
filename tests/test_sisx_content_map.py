import pytest
from tools.recovered.asphalt3_sisx_content_map import parse_gameparts
NS="http://www.n-gage.nokia.com/schemas/DPB/GameMetadata/1.2"
def wrap(parts): return f'<root xmlns:n="{NS}"><n:GamePackage>{"".join(parts)}</n:GamePackage></root>'
def part(pid,ids):
 c="".join(f"<n:CID>cid:{i}@content.nokia.com</n:CID>" for i in ids)
 return f"<n:GameParts><n:GamePartID>{pid}</n:GamePartID><n:MainPartFlag>0</n:MainPartFlag><n:Priority>1</n:Priority><n:ProtectedFlag>0</n:ProtectedFlag><n:MasterCID>cid:{ids[0]}@content.nokia.com</n:MasterCID>{c}</n:GameParts>"
def test_odd_even_order(tmp_path):
 p=tmp_path/"m.xml"; p.write_text(wrap([part("163",[11,13,12,14])]),encoding="utf-8")
 assert parse_gameparts(p)[0]["cid_order"]=="odd_then_even"
def test_duplicate_rejected(tmp_path):
 p=tmp_path/"m.xml"; p.write_text(wrap([part("163",[11]),part("164",[11])]),encoding="utf-8")
 with pytest.raises(ValueError,match="duplicate CID"): parse_gameparts(p)
def test_bad_cid_rejected(tmp_path):
 p=tmp_path/"m.xml"; p.write_text(wrap([part("163",[11]).replace("cid:11@content.nokia.com","11")]),encoding="utf-8")
 with pytest.raises(ValueError,match="unsupported CID"): parse_gameparts(p)
