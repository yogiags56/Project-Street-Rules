# GH-001 — E32 Header and Relocation Audit

## Scope

Static audit of the original Asphalt 3 E32 executable extracted from the user's supplied recovery material. The executable was not added to this repository.

## Input identity

- File size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- E32 marker: `EPOC`

The observed identity matches the project's documented executable baseline.

## Header values observed

| Field | Value |
|---|---:|
| Code file offset | `0x9C` |
| Code virtual base | `0x8000` |
| Code size | `0x160C30` |
| Data file offset | `0x160CCC` |
| Data virtual base | `0x400000` |
| Data size | `0xA9B8` |
| BSS size | `0x5000` |
| Entry point | `0xEA2A8` |
| Import section offset | `0x16B684` |
| Code relocation offset | `0x16BE9C` |
| Data relocation offset | `0x16F7EC` |
| DLL references | 12 |

Derived ranges:

- Code file range: `[0x9C, 0x160CCC)`
- Data file range: `[0x160CCC, 0x161684)`
- Code VA range: `[0x8000, 0x168C30)`
- Data VA range: `[0x400000, 0x40A9B8)`
- Data+BSS VA end: `0x40F9B8`

The entry point `0xEA2A8` is inside the code VA range.

## Correction: BSS size

The E32 header reports BSS size `0x5000`. An earlier recovered relocation parser contained `BSS_SIZE=0x674`; that constant did not match the executable header.

The relocation parser and Ghidra workflow documentation have been corrected to use `0x5000`. BSS is zero-initialized memory and is not a file-backed portion of the data segment.

## Additional executable checks (2026-12-04)

The original executable was re-opened from the rebuild2 recovery archive and re-identified by size and SHA-256. The header/import inspector completed successfully and reported 12 DLL reference blocks and 403 raw import references. Its largest import block was `drtaeabi{000a0000}.dll` with 312 references.

Eleven explicit header/layout assertions passed: EPOC marker, code/data/BSS sizes, entry point, code/data virtual bases, code/data file offsets, code-file end matching data-file start, and data file range contained within the executable.

The corrected relocation parser was syntax-compiled and run against this exact executable. It exited successfully with 6,338 code entries and 13 data entries parsed, across 225 blocks total, with zero parser errors. Its code-target classification is 5,704 code, 1 code-end sentinel, 426 data, 207 BSS, and 0 other.

These checks validate the supplied binary and static parser behavior. They do not constitute a Ghidra import test.

## Relocation parser results

The recovered read-only parser was run against the exact executable identified above, with the BSS constant corrected:

| Table | Payload size | Declared / parsed entries | Blocks | Parser errors |
|---|---:|---:|---:|---:|
| Code relocations | `0x3948` | 6,338 / 6,338 | 223 | 0 |
| Data relocations | `0x2C` | 13 / 13 | 2 | 0 |

Code relocation target classification:

| Target range | Count |
|---|---:|
| Code | 5,704 |
| Code-end sentinel | 1 |
| Data | 426 |
| BSS | 207 |
| Other | 0 |

All 13 data relocation target values fell within the code range.

The corrected parser also passed Python bytecode compilation. These results validate parsing and range classification only; they do not prove that all E32 relocation types or loader semantics are fully understood.

## Import inventory

The E32 import inspector reported 12 DLL reference blocks and 403 raw import references. The largest block is `drtaeabi{000a0000}.dll` with 312 references. ABI ordinal and symbol identity resolution remains a separate task.

## Ghidra implications

For the next Ghidra import pass:

1. Preserve the exact input hash in the local project notes.
2. Use the verified code and data file/VA pairs and lengths.
3. Represent BSS as a zero-initialized memory region of size `0x5000`, not as file-backed bytes.
4. Keep relocation application separate until the relocation type semantics and loader assumptions are independently established.
5. Verify ARM/Thumb mode per function or region; do not infer mode from this header audit.
6. Compare Ghidra's resulting memory map with the ranges recorded here before interpreting decompiler output.

## Status

- Header identity and key fields: verified against the supplied executable.
- Code/data file ranges: internally consistent and contiguous.
- Code/data VA ranges: non-overlapping.
- Relocation block parsing: 6,351 entries parsed, zero parser errors.
- BSS classification: corrected to header value `0x5000`.
- Ghidra import and loader behavior: not yet tested in Ghidra.
- Full relocation application semantics: unresolved.
