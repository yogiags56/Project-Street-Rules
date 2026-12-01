# Original Research Inputs — Hash and Provenance

These are identifiers for locally supplied research inputs. The files themselves are intentionally not committed to this public repository.

| Input | Size | SHA-256 | Repository policy |
|---|---:|---|---|
| `Asphalt.3.Street.Rules.n-gage` outer multipart container | 12,110,467 bytes | `68c5ae13ce970bdeed24fcc3bd026576f97aa3124fde28ba91152a7825b34bae` | Keep local |
| Extracted `asphalt3.exe` | 1,505,312 bytes | `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c` | Keep local |
| `ngifilemanagerfactory_2000afe3.dll` | See local extraction manifest | `fd36a0163075d36c56f04ef8fd0f45ccd717c229939c01aae247568c34d7a555` | Keep local |

## SIS extraction record

The outer container holds two SIS packages:
- Metadata: Nokia / Asphalt3, 46,566 bytes, UID `0x2000AFE3`, 5 files.
- Game: Gameloft / Asphalt3, 12,063,185 bytes, UID `0x2000AFE3`, 42 files.

The extraction produced 47 files; all 47 embedded SHA-1 checks passed. The Game package's total uncompressed file data is 13,313,482 bytes.

## Important

Hashes are for identification and reproducibility, not redistribution permission. Do not commit the executable, factory DLL, SIS packages, BAR/NGDAT archives, or extracted game assets without clear rights to distribute them. Each researcher should provide their own legally obtained local copy.
