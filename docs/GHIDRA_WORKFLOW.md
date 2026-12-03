# Ghidra Workflow — Asphalt 3: Street Rules

## Purpose

Ghidra is an analysis and cross-validation tool for the original Symbian E32 executable. It does not replace the existing Python parsers, binary fingerprints, or evidence reports. A decompiler output is a hypothesis until it is checked against raw bytes, control flow, references, and an independent parser.

This workflow is intended for Ghidra 11.4.3 or a compatible release. The repository does not claim that a specific Ghidra version has already analyzed the executable.

## Input and handling boundary

- Analyze a legally obtained local copy of the original executable.
- Do not commit the executable, SIS packages, DLLs, BAR/NGDAT archives, extracted commercial assets, or a Ghidra project containing those payloads.
- Commit scripts, original-independent notes, hashes, address catalogs, and minimal non-infringing evidence.
- Record the exact input SHA-256 in every analysis session. The currently documented executable hash is `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c` (1,505,312 bytes). Stop and investigate if the local input differs.

## E32 address mapping baseline

The current static-analysis baseline records:

| Region | File offset | Address base |
|---|---:|---:|
| Code | `0x9C` | `0x8000` |
| Data | `0x160CCC` | `0x400000` |

The original E32 header reports BSS size `0x5000` (not `0x674`, which was an incorrect constant in an earlier recovered relocation script). BSS is zero-initialized memory and does not occupy bytes in the executable's data file range. The corrected parser and audit now use the header value.

For a location already established to belong to the code region:

`VA = 0x8000 + (file_offset - 0x9C)`

For a location already established to belong to the data region:

`VA = 0x400000 + (file_offset - 0x160CCC)`

Derived from the verified header: code VA range `[0x8000, 0x168C30)`, data VA range `[0x400000, 0x40A9B8)`, and data+BSS VA end `0x40F9B8`. The entry point `0xEA2A8` lies within the code VA range. These are region-specific translations, not a universal file-offset conversion. Do not map gaps, headers, relocation data, or unknown regions using either formula. Validate segment sizes, permissions, alignment, relocation behavior, and overlap against the E32 header and loader output before creating memory blocks.

### Import strategy

1. Prefer a verified E32/Symbian loader when available and inspect the resulting memory map.
2. If the installed Ghidra build has no suitable loader, import as raw binary only as a controlled fallback.
3. For raw import, create separate blocks only for ranges whose file offsets, virtual bases, and lengths have been independently established. The table above supplies base pairs, not block lengths.
4. Keep the original file offset visible in notes and exported catalogs.
5. Do not assume the whole executable is ARM state. Confirm ARM/Thumb state at each function or code region; unresolved mode must remain unresolved.
6. Do not invent relocation fixups or import symbols. Mark unresolved loader behavior explicitly.

## Analysis sequence

### A. Identity and memory map
- Verify file size and SHA-256.
- Record loader, language/compiler selection, image base, blocks, permissions, and relocation handling.
- Compare code/data boundaries with the E32 header inspector output.
- Save the Ghidra project locally, outside this public repository.

### B. Initial code analysis
- Run conservative disassembly and function discovery.
- Review suspicious function boundaries, literal pools, jump tables, and ARM/Thumb transitions manually.
- Export function entry points and defined strings using `tools/ghidra/ExportProgramInventory.py`.
- Keep auto-analysis findings separate from confirmed findings.

### C. Targeted Stage 4D investigation
Prioritize the already documented Stage 4D-3N targets:
- `0xCD168` — allocation wrapper candidate
- `0x59500` and `0xF247C` — transform paths
- `0x5967C` — tree/list traversal candidate

For each target, capture:
- Ghidra function entry and function body range
- raw instruction words and file offsets
- callers and callees
- incoming/outgoing references
- stack/register behavior and relevant structure offsets
- competing interpretations and confidence level

Treat these addresses as existing research targets, not proof of a function's semantic name.

### D. Cross-validation
Compare Ghidra observations with:
- `src/asphalt3/` E32/BAR parsers
- `tools/stages/` and `tools/recovered/` stage analyzers
- tests under `tests/`
- existing Stage 4D-3K, 3L, 3M, and 3N reports

A match must be specific: instruction words, direct branch destinations, literal values, pointer targets, or table layouts. Similar decompiler pseudocode alone is insufficient.

### E. Evidence and reporting
For each conclusion, record:
- input SHA-256 and file size
- Ghidra version and loader/language configuration
- address (VA) and corresponding file offset, when known
- raw bytes/instruction words
- xref/caller/callee evidence
- independent Python/tool cross-check
- status: `confirmed`, `strong_candidate`, `candidate`, or `unresolved`
- confidence and what would falsify the interpretation

Never promote a candidate to confirmed solely because Ghidra assigned a function name or type.

## Milestones

1. **GH-001 — Import and memory-map audit:** verify E32 loader/mapping and record unresolved relocation/mode questions.
2. **GH-002 — Function inventory:** export functions, strings, blocks, and references; review target functions.
3. **GH-003 — Stage 4D-3N cross-check:** compare the four target paths with existing fingerprints and reports.
4. **GH-004 — Architecture catalog:** build verified class/vtable/RTTI and subsystem maps only when evidence supports them.

## Completion criteria

A Ghidra milestone is complete only when its artifacts are reproducible from the same input hash, its address mapping is documented, and its findings have been independently checked. A successful import or decompilation is not a reverse-engineering completion milestone.
