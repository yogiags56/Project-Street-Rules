# GH-003 — ARM Callgraph Candidates and Tree Helper Trace

## Scope

This report combines the supplied Stage 4D-3N selected ARM-state disassembly with a read-only scan of the exact original executable. The scan decodes ARM `BL` immediate targets from aligned 32-bit words across the header-declared code range.

The scan is deliberately called a **candidate xref scan**. It does not distinguish executable instructions from embedded literal data, establish function boundaries, or replace Ghidra's reference database.

## Input identity

- File size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- Code file offset: `0x9C`
- Code VA base: `0x8000`
- Code size: `0x160C30`

## Candidate direct-call references

The full linear scan found the following matching ARM BL encodings for selected targets:

| Target | Candidate callsites | Evidence status |
|---|---|---|
| `0x59500` | `0x590F0`, `0x59230`, `0x59334`, `0x59438` | `0x590F0` is present in supplied disassembly; other three are raw-scan candidates |
| `0x5967C` | `0x59174` | Present in supplied disassembly |
| `0x59764` | `0x59748` | Present in supplied disassembly |
| `0x59AE4` | `0x597F8`, `0x5985C`, `0x598AC`, `0x598D0`, `0x59934`, `0x599CC`, `0x599F0`, `0x59A84`, `0x59AA8`, `0x59D04`, `0x59D68` | Raw-scan candidates |
| `0x59C6C` | `0x597AC`, `0x598E4`, `0x59948`, `0x59ACC` | Raw-scan candidates |
| `0x59EB4` | `0x597C4`, `0x59804`, `0x5986C`, `0x59970`, `0x5998C`, `0x59A18`, `0x59A44`, `0x59D30` | Raw-scan candidates |
| `0x59EBC` | `0x59830`, `0x59A04` | Raw-scan candidates |
| `0x59EE4` | `0x59888`, `0x599A8`, `0x59A60` | Raw-scan candidates |
| `0xF247C` | `0x0FDB0`, `0x0FE44`, `0x0FE50`, `0x0FE7C`, `0x0FE88`, `0x54BA0`, `0x5951C` | `0x5951C` is present in supplied disassembly; others are raw-scan candidates |

The scanner also returns large candidate sets for common import veneers and allocator wrappers. Those totals must not be read as confirmed callers: the full code segment includes words that may be literal pools, jump tables, or other embedded data.

## Confirmed local control-flow observations from supplied disassembly

### Caller path into the tree lookup/update helper

At `0x59174`, the caller executes `BL 0x5967C`. Immediately before the call it prepares:
- `r0 = r6 + 0x14`, the auxiliary structure/anchor address;
- `r1 = r11 - 0x44`, a pointer to local search/record data.

The return value is retained in `r12`; the caller then copies three words from its local record to the returned address. This supports the existing structural interpretation that the helper returns a payload/record location at a selected node-relative offset. The exact record meaning is unresolved.

### Tree traversal at 0x5967C

The supplied disassembly shows:
- root/sentinel-related pointers loaded through `[r0]` and `[root + 4]`;
- comparison key and node key loaded from the caller record and node offset `+0x10`;
- comparator calls through import veneer `0xF258C`;
- left/right traversal through node offsets `+0x08` and `+0x0C`;
- a conditional path into `0x59764`;
- final return value formed by adding `0x14` to the selected node/candidate pointer.

This is consistent with an ordered-tree lookup followed by an insertion/update path. It does not establish a standard-library tree implementation or exact class identity.

### Tree update helper at 0x59764

The supplied disassembly shows `0x59764` receives four pointer-like arguments in `r0-r3`, stores them in callee-saved registers, and performs comparisons and helper calls around the candidate node and anchor. It contains branches to additional helpers at `0x59AE4`, `0x59C6C`, `0x59EB4`, `0x59EBC`, and `0x59EE4`.

The available selected disassembly excerpt ends at `0x59890`, so this report does not claim a complete control-flow graph for `0x59764`. The remaining body through its return must be inspected before assigning exact insertion, rotation, balancing, or ownership semantics.

## Byte-transform path

The selected disassembly confirms:
- caller at `0x590F0` invokes `0x59500`;
- `0x59500` loops over the buffer and calls `0xF247C` at `0x5951C`;
- `0xF247C` is an import veneer whose literal is `0x191` (ordinal 401) in the recovered import map.

Therefore `0xF247C` is not a standalone transform routine or a multi-entry jump table in this context; it is the veneer used for the imported per-byte operation. The semantic name of ordinal 401 remains unresolved.

## Allocation wrapper context

The supplied disassembly at `0x590A4` calls `0xCD168` with the requested size in `r0`. The allocator wrapper's previously documented behavior remains:
- call import veneer `0xF26DC` (libc ordinal 221);
- on non-null allocation, pass pointer, zero, and requested size to `0xF25A4` (euser ordinal 1955);
- on failure, take a separate error path through drtaeabi import veneers.

The large number of raw BL scan hits to `0xCD168` is not a confirmed caller count and is intentionally not reported as such.

## Next Ghidra validation

1. Import the exact executable and verify the GH-001 memory map.
2. Navigate to each candidate callsite and confirm whether Ghidra disassembles it as an ARM BL instruction.
3. Confirm the target address and containing function for every candidate.
4. Inspect the complete `0x59764` body through its actual return.
5. Record Ghidra function boundaries, incoming references, outgoing references, and any literal/data references separately.
6. Confirm whether the `0x59230`, `0x59334`, and `0x59438` calls to `0x59500` are executable callsites.
7. Do not infer tree rotations, balancing strategy, or ownership from the current partial helper excerpt.

## Status

- Original input identity: verified.
- Candidate ARM BL target scan: executed.
- Selected disassembly confirms `0x59174 -> 0x5967C`, `0x59748 -> 0x59764`, `0x590F0 -> 0x59500`, and `0x5951C -> 0xF247C`.
- Other scan hits: candidates pending Listing confirmation.
- Complete `0x59764` CFG and tree semantics: unresolved.
- Ghidra-generated xrefs/function inventory: pending actual Ghidra import.
