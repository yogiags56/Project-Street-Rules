# GH-002 — Static Target Crosswalk (Pre-Ghidra)

## Scope and limitation

This is a byte-level address crosswalk generated from the exact original E32 executable identified below. It is a preparation artifact for Ghidra, not a Ghidra function inventory, disassembly, or semantic analysis. No Ghidra executable/headless analyzer was available in the current analysis environment, so no Ghidra import or function discovery is claimed.

## Input identity

- Size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`

## Address conversion

For addresses already confirmed to belong to the code region:

`file_offset = 0x9C + (VA - 0x8000)`

The conversion was applied only to the entry point and the four previously documented Stage 4D-3N targets. Every resulting range falls inside the header-declared code segment.

## Raw instruction-word fingerprints

All words below are little-endian 32-bit values read directly from the executable. They are not presented as a disassembly or proof of function boundaries.

| Target label from existing research | VA | File offset | First eight words |
|---|---:|---:|---|
| Entry point | `0xEA2A8` | `0xE2344` | `E51B2018 E51B301C E0222003 E51B3020 E0220003 E51BC02C E51B302C E51B202C` |
| Allocation candidate | `0xCD168` | `0xC5204` | `E1A0C00D E92DD830 E24CB004 E1A05000 EB009557 E2504000 1A00000A E2800004` |
| Transform candidate A | `0x59500` | `0x5159C` | `E1A0C00D E92DD830 E24CB004 E1A04001 E3A05000 EA000003 E7D50004 EB0263D6` |
| Transform candidate B | `0xF247C` | `0xEA518` | `E51FF004 00000191 E51FF004 000000DB E51FF004 00000039 E51FF004 00000013` |
| Tree/list candidate | `0x5967C` | `0x51718` | `E1A0C00D E92DD9F0 E24CB004 E24DD04C E1A07000 E1A08001 E5905000 E5954004` |

## Observations (not semantic conclusions)

- The first words at `0xCD168`, `0x59500`, and `0x5967C` are consistent with ARM-style function prologues. This byte pattern alone does not establish the active processor mode or the exact function boundary.
- The words at `0xF247C` repeat an `LDR pc, [pc, #-4]`-style instruction followed by a 32-bit value. This region may be a jump/thunk table rather than a conventional function body. It must be examined in Ghidra with references and surrounding bytes before assigning a function label.
- The entry-point bytes are recorded as a fingerprint only; the entry point may be a startup stub or part of a larger initialization path.

## Required Ghidra checks

1. Confirm the imported program's memory blocks match the GH-001 file and virtual ranges.
2. Inspect the entry point and all five addresses in Listing and Decompiler.
3. Check whether Ghidra recognizes the regions as ARM, Thumb, data, literal pools, or thunks.
4. Inspect incoming references, direct branch targets, and function body boundaries.
5. Compare raw words against the values in this report and the existing Stage 4D-3N analyzer fingerprints.
6. Export the resulting function inventory only after the memory map and language configuration are verified.

## Status

- Exact input identity: verified.
- Address-to-file-offset conversion for five locations: verified.
- Raw-word fingerprints: captured.
- Ghidra import, function discovery, ARM/Thumb confirmation, and xref analysis: pending.
- Semantic labels: remain candidates, not confirmed.
