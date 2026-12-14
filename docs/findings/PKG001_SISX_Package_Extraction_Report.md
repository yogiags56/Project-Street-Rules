# PKG-001 — N-Gage multipart SISX extraction report

**Status:** Complete for the supplied `Asphalt.3.Street.Rules.n-gage` input.  
**Scope:** Container parsing, SIS controller/data extraction, per-file hash verification, and executable identity recovery.  
**Boundary:** Original commercial SIS payloads and extracted game files remain local; no copyrighted payload bytes are included in this report or the extraction tool.

## Input identity

| Item | Value |
|---|---|
| Uploaded container | `Asphalt.3.Street.Rules.n-gage` |
| Container size | 12,110,467 bytes |
| Container SHA-256 | `68c5ae13ce970bdeed24fcc3bd026576f97aa3124fde28ba91152a7825b34bae` |
| Metadata SIS SHA-256 | `567764f3e2af3831752175951619bd6d8b4fbe745cab10103a5965bddeedbdaf` |
| Game SIS SHA-256 | `fe236e2c6adc45d6338b114ecc7f39334c44f4b1102ebfd553760c8b90fc2296` |

The multipart container has a 317-byte RetailerInfo XML part, a 46,566-byte metadata SIS part, and a 12,063,185-byte game SIS part. Both SIS parts use UID1 `0x10201A7A` and package UID3 `0x2000AFE3`.

## Extraction results

| SIS part | Package | Vendor | Files | Uncompressed total | Embedded SHA-1 |
|---|---|---|---:|---:|---:|
| 1 — metadata | Asphalt3 | Nokia | 5 | 51,255 bytes | 5/5 passed |
| 2 — game | Asphalt3 | Gameloft | 42 | 13,313,482 bytes | 42/42 passed |
| **Total** | | | **47** | **13,364,737 bytes** | **47/47 passed** |

The parser reads SISContents, decompresses the SISController, reads SISInstallBlock file descriptions, traverses SISData/SISDataUnit arrays, and extracts each SISFileData payload. Every extracted file's SHA-1 matches the digest in its SISHash metadata. Each declared uncompressed size also matches the actual decompressed byte count.

## Recovered executable identity

| Field | Value |
|---|---|
| SIS target | `!:\sys\bin\asphalt3.exe` |
| File index | 40 (game SIS data unit 0) |
| Extracted size | 1,505,312 bytes |
| SHA-256 | `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c` |
| Identity comparison | Exact match to the previously recorded original-executable baseline |

This exact SHA-256 match reconnects the supplied N-Gage package to the executable used by the earlier E32, relocation, import, and Stage 4D investigations. The game SIS also contains the 12 BAR/NGDAT archives and `ngifilemanagerfactory_2000afe3.dll`; payloads were extracted locally and their hashes are available in the generated inventory.

Other recovered files include the 30,824-byte `ASPHALT3.EXEv` install-time executable, `backup_registration.xml`, two Arena files (`config.xml`, `game.rsc`), and UI/achievement assets.

## Reproduction

```bash
python tools/recovered/asphalt3_sisx_extractor.py Asphalt.3.Street.Rules.n-gage --out /tmp/asphalt3_sisx
```

The command writes extracted files, `inventory.json`, and `file_manifest.csv` under the chosen output directory. Do not commit generated payloads. The source package remains a local research input.

## Limitations

- Validates package structure, per-file decompression sizes, and embedded SHA-1 file digests; it does not emulate Symbian installation.
- SIS package-level CRC fields and signature/certificate trust were not independently validated.
- Executable identity is verified; this milestone makes no new E32 semantic claims beyond the prior reverse-engineering baseline.
