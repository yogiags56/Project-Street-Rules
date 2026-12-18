# Asphalt 3: Street Rules — N-Gage 2.0 roadmap

## Current focus
Reverse engineering only. Native engine reconstruction and Android ARM64 port remain deferred.

| Stage | Status | Evidence / remaining work |
|---|---|---|
| 1. Acquisition/package dissection | PKG-001/002/003 complete; PKG-004 active — BAR parser zlib check corrected | 47/47 file SHA-1 checks pass; executable SHA-256 matches prior baseline. Three logical GameParts contain 150 unique CIDs; 13 archive payloads are fingerprinted. Game SIS root CRC mismatch and self-issued signer certificate remain unresolved provenance issues. |
| 2. BAR archive format | Core format parsed | 13 archives, 1,942 entries; 1,700 resources decoded with observed length-prefixed zlib wrapper. Flag semantics remain unknown. |
| 3A. BAR extraction/decompression | Active — decoder bug fixed, full corpus audit pending | Corrected the zlib signature check in the canonical parser; added focused wrapper tests. Need rerun all 13 archives and classify 42 NGDAT RLE failures separately. |
| 3B. BSP inner format | Active | Family inventory and candidate RGB565 previews exist; header and pixel semantics are not fully proven. |
| 3C. OBJ/VOBJ | Pending | No validated parser yet. |
| 3D. RLE/TGA/other image formats | Pending | Need format identification and independent validation. |
| 4A. E32 identity/header | Complete | E32 executable identity and section offsets verified. |
| 4B. Import parsing | Structural parsing complete | 403 raw import references; ABI-specific ordinals and symbol identities remain unresolved. |
| 4C. NGI factory DLL | Active | Payload identity verified; compressed body/export recovery unresolved. |
| 4D-1. Resource pointer scan | Complete as candidate inventory | 231 strings and 354 aligned pointer candidates. |
| 4D-2. ARM resource-table trace | Partial | Four tables and 55 direct LDR literal references documented; original analyzer source missing. |
| 4D-3. Resource factory/stream | Partial | Factory, bounded read, seek, length-prefixed decompression path documented. |
| 4D-3E. Provider lifecycle | Findings preserved; original source missing | Any new implementation must be marked reconstructed. |
| 4D-3F. Provider factory/wrapper | Findings preserved; original source missing | Factory, wrapper and opaque identifier path documented. |
| 4D-3G. Provider vtable/RTTI | Findings preserved; original source missing | `ngi::CFileManagerS` and slot `+0x50` documented. |
| 4D-3H. File interface/CFileS | Findings preserved; original source missing | RTTI hierarchy and one constructor branch documented. |
| 4D-3I. CFileS virtual methods | Findings preserved; original source missing | Delegation and observer interface documented. |
| 4D-3J. Observer/provenance | Findings preserved; original source missing | Four callbacks and wrapped-pointer origin documented. |
| 4D-3K. Provider fallback/backend RTTI | Source and analyzer migrated | 31 ARM instruction words, 2 vtable literals, 5 RTTI records; runtime class identity remains unresolved. |
| 4D-3L. CArchivedFileManager/12 BARs | Source and analyzer migrated | 10 instruction fingerprints, 4 RTTI records, 12 archive names and manager vtable checked. |
| 4D-3M. Archive-entry layout | Source and analyzer migrated | 21 instruction fingerprints, 8 direct BL targets; 32-byte stride and stream-read path mapped. |
| 4D-3N. Allocation/transform/list internals | Active — core paths traced | Allocation wrapper, in-place byte transform and ordered-tree traversal mapped; import names and node semantics unresolved. |
| 4D continuation. ARM/Thumb and function mapping | Pending | Full mode mapping, relocation semantics, function boundaries and symbols. |
| 5. Engine architecture reconstruction | Pending | Rendering, camera, physics, AI, controls, audio, UI and streaming. |
| 6. Reverse-engineering validation | Partial | Static fingerprint checks; runtime/emulator cross-checks pending. |
| 7. Native engine reconstruction | Deferred | Do not start yet. |
| 8. Android ARM64 port | Deferred | Do not start yet. |
| 9. Modest Edition character modifications | Specified, deferred | Sporty jacket + long pants; preserve face, hair, palette, identity and art style. |
| 10. Integration/optimization/testing | Deferred | After earlier reverse-engineering and architecture work. |

## Canonical source and recovery status

The canonical source of truth is [Project-Street-Rules](https://github.com/yogiags56/Project-Street-Rules), branch `main`. The repository holds code, documentation, test suites, analysis results and provenance. Original commercial game binaries, SIS/BAR payloads, and copyrighted media are local research inputs and are not committed to the public repository.

The incoming `v1.9.0-dev-rebuild2` archive is a cumulative partial recovery, not a complete restoration of the former `v1.8.0-dev` workspace. It contains recovered core source, stage analyzers, reports and analysis datasets. Historical source modules for Stage 4D-2 and Stage 4D-3E through 4D-3J remain unavailable as original files; findings are retained in reports/context and any replacement must be marked reconstructed.
