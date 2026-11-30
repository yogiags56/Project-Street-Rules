# Stage 4D-3N — Allocation, byte transform, and auxiliary tree trace

**Status:** Active; core call paths structurally traced, imported API names and full node semantics unresolved  
**Input:** Original `asphalt3.exe`, extracted from the uploaded N-Gage SIS package  
**Executable size:** 1,505,312 bytes  
**SHA-256:** `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`

## 1. Provenance and binary identity

The uploaded `Asphalt.3.Street.Rules.n-gage` is a `multipart/mixed` N-Gage install container with a Nokia Shop retailer-info XML part and two SIS packages:

| Part | Package vendor | Package name | SIS size | Files |
|---|---|---|---:|---:|
| Metadata | Nokia | Asphalt3 | 46,566 bytes | 5 |
| Game | Gameloft | Asphalt3 | 12,063,185 bytes | 42 |

Both packages use package UID `0x2000AFE3`. The 47 extracted files passed their embedded SHA-1 checks (47/47). The Game package contains 13 BAR/NGDAT archives and the original executable.

The extracted `sys/bin/asphalt3.exe` is exactly the executable expected by the earlier Stage 4D-3K/3L/3M evidence: size 1,505,312 bytes and SHA-256 `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`. This closes the previous missing-input gap for the static executable fingerprint tests. It does **not** restore the missing historical Stage 4D-2 or 4D-3E–3J source modules.

## 2. `0xCD168` — allocation wrapper

Observed control flow:

1. The requested size enters in `r0` and is preserved in `r5`.
2. The helper calls the import thunk at `0xF26DC`, mapped by the recovered E32 import table to `libc` ordinal 221.
3. A non-null result is preserved in `r4`; the failure branch is skipped.
4. The success path calls `0xF25A4` with `(pointer, 0, requested_size)`. The thunk maps to `euser` ordinal 1955.
5. The failure path is distinct: it calls `drtaeabi` ordinals 177, 191, 184 and 182 via `0xF236C`, `0xF25AC`, `0xF240C` and `0xF23BC`, then reaches the common return with a null pointer.
6. `0xCD1CC` is a companion null-guarded cleanup wrapper; for non-null input it calls the `libc` import at `0xF2574` (ordinal 98).

**Interpretation:** `0xCD168` is an allocation-and-initialization wrapper by observed behavior. The exact imported API names, failure semantics, and ownership contract are not proven; ordinals are retained rather than guessed.

## 3. `0x59500` / `0xF247C` — in-place byte transform

`0x59500` receives the buffer pointer in `r1`, iterates from index zero, and obtains the loop bound through `0xF25CC` (mapped to `libc` ordinal 361). Each iteration reads one byte from `buffer[index]`, passes the byte value to `0xF247C`, and writes the returned value back to the same position.

`0xF247C` is an import veneer whose literal resolves to `libc` ordinal 401. Therefore the transform is a per-byte, in-place operation delegated to an imported routine. Its exact API name and semantic purpose remain unresolved.

## 4. `0x5967C` — auxiliary ordered-tree traversal

Observed structure:

- The helper receives the auxiliary anchor at `entry + 0x14` and a pointer to the local search/record data.
- It follows a root/sentinel relationship and traverses candidate nodes.
- Node links are read at offsets `+0x08` and `+0x0C`.
- A value at node offset `+0x10` is compared with the search key through import thunk `0xF258C`, mapped to `libc` ordinal 350.
- The sign of the comparison selects the `+0x08` or `+0x0C` link.
- The path may call `0x59764` to update/link the structure.
- The helper returns a pointer offset by `+0x14` from its selected node/candidate; the caller copies a three-word local record to that returned region.

**Interpretation:** this is consistent with an ordered binary-tree lookup/update path. The exact node type, comparator API name, root/sentinel semantics, and meanings of the three copied words remain unproven.

## 5. Validation

The new Stage 4D-3N checker validates the exact executable identity and 21 instruction fingerprints, 7 direct call targets, and 11 import veneer/ordinal pairs. The recorded rebuild2 test report states that all checks passed. This repository migration does not claim a new local test execution.

## 6. Remaining work

1. Resolve the relevant `libc`, `euser`, and `drtaeabi` import ordinals against an authoritative Symbian SDK/import map; do not infer names from ordinal numbers alone.
2. Trace the full `0x59764` insertion/update helper and surrounding `0x59xxx` callers to establish node allocation and ownership.
3. Cross-check the tree's key and payload layout against actual BAR entry names/metadata where possible.
4. Confirm the byte transform with controlled byte vectors or a known-good implementation of the resolved import.
5. Only then assign semantic names to the three-word record and tree node.

## 7. Scope limits

This is static ARM-state analysis. No runtime execution, emulator test, or game modification was performed. The new trace does not claim to reconstruct the original missing historical source files.
