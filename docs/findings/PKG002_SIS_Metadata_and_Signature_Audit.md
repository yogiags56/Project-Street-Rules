# PKG-002 — SIS metadata, signatures, and installation semantics

**Status:** Metadata audit completed against both SIS parts in the supplied N-Gage multipart container. Original SIS packages and extracted game payloads remain local.

## Package identity

| Field | SIS part 1 — Nokia metadata | SIS part 2 — Gameloft game |
|---|---|---|
| Package name | Asphalt3 | Asphalt3 |
| Header UID3 / controller UID | 0x2000AFE3 / 0x2000AFE3 | 0x2000AFE3 / 0x2000AFE3 |
| Vendor | Nokia | Gameloft |
| Version | 1.0.0 | 1.2.7 |
| SISInfo timestamp | 2008-02-19 17:54:08 | 2008-04-09 20:09:00 |
| Install type | 0 — Installation | 2 — Partial upgrade |
| Install flags | 0 | 0 |
| Supported language IDs | [1] | [1] |
| User-selectable options | 0 | 0 |
| File descriptions | 5 | 42 |
| Data index | 0 | 0 |

Both package header UID3 values match the UID in their SISController.

## Prerequisites and install manifest

Both controllers have target-device prerequisite UID `0x101F7961`, named `Series60ProductID`, from-version 0.0.0, with no upper version bound. The separate package-dependencies array is empty. All 47 file descriptions use install operation 1.

The two executables, `asphalt3.exe` and `ngifilemanagerfactory_2000afe3.dll`, carry the same four-byte SISCapabilities mask `BC F5 0F 00` (little-endian value `0x000FF5BC`).

## Outer N-Gage metadata

The 317-byte RetailerInfo XML identifies Nokia Shop, RetailerID 4, ProtocolType 1, and NGageAccountSupport 1.

The extracted `metadata.xml` identifies title **Asphalt 3 - Street Rules**, Game UID `2000AFE3`, Game Class ID `E54C`, Vendor ID `7000003B`, and Game Package ID `10b`. It declares three logical GameParts (IDs 163, 164, 165), each with 50 CIDs. GamePart 2 is the main part and is protected; parts 1 and 3 are not marked main. These three logical GameParts are not the same thing as the two physical SIS MIME parts.

The game-side `gameinfo.xml` names `Asphalt3.exe`, GameType SINGLE, InvitationPossibleFlag 1, and RankingPossibleFlag 1. `achievements.xml` contains 20 visible achievements worth 1,000 points total, with English, French, German, Italian, Spanish, Simplified Chinese, and Traditional Chinese labels.

**Observed malformed XML:** Arena `config.xml` is not well-formed. Its first setting has `value="2.50.009"allowOverride="true"` without whitespace between attributes. The audit preserves this as an observed source defect rather than silently repairing it.

## Signature audit

Each controller contains one signature and one embedded X.509 certificate. The signature algorithm OID is `1.2.840.113549.1.1.5` (SHA-1 with RSA). OpenSSL verified the signature bytes for both controllers using the public key from each embedded certificate.

| SIS part | Certificate subject | Issuer | SHA-256 fingerprint |
|---|---|---|---|
| 1 | Nokia Corp.; Asphalt3_1.2.7_NG101_m; Symbian Signed ContentID | Symbian CA I | `610A7E1911CA105661474837266A2B48637C8E252D9AE15B3F30EDF464C910E4` |
| 2 | BiNPDA; email Read.NFO | Same BiNPDA certificate (self-issued) | `EED2176EB8A6A22AF5AA3B771253A0246E127826509DC0D1525CF288F22D0950` |

A valid signature proves the controller was signed by the private key corresponding to that embedded certificate. It does not prove that the certificate is trusted or that the signer was authorized by Gameloft. The self-issued second certificate, whose subject differs from the SIS vendor string, is a provenance warning, not proof of malicious modification. The Nokia issuer certificate/root was not included, so full PKI trust validation remains open.

The SISInfo timestamp is not a secure signing timestamp. The Nokia certificate validity begins after the SISInfo creation date; that discrepancy alone does not establish invalid signing.

## SIS root checksum audit

Using CRC-16/CCITT with initial value zero over the complete padded SIS fields:

| SIS part | Field | Stored | Recomputed | Result |
|---|---|---:|---:|---|
| 1 | Controller | 0x849B | 0x849B | Match |
| 1 | Data | 0xF9D2 | 0xF9D2 | Match |
| 2 | Controller | 0x7B63 | 0x72C0 | Mismatch |
| 2 | Data | 0x8C5A | 0x605B | Mismatch |

The two root CRC mismatches in the game SIS remain unresolved. They do not negate the controller signature verification or the 42/42 embedded per-file SHA-1 matches, but the game SIS does not pass this optional root-checksum test. Investigate with an independent SIS implementation before making a provenance conclusion.

## Reproduction

```bash
python tools/recovered/asphalt3_sisx_metadata_audit.py Asphalt.3.Street.Rules.n-gage --json /tmp/asphalt3_pkg002_audit.json
```

Next: compare the root CRCs with an independent Symbian SIS parser, obtain the Nokia issuer certificate for chain validation, and map the three logical GameParts/CID groups to actual package contents. Keep original game assets local.
