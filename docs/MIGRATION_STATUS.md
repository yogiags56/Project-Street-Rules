# Migration Status — Project Street Rules

Last updated: 2026-12-15

## Canonical repository

https://github.com/yogiags56/Project-Street-Rules  
Default branch: `main`

## Migrated source and documentation

- [x] Canonical README, repository policy, `.gitignore`, contribution guide, workflow instructions and roadmap.
- [x] Core Python modules: BAR parser, BSP header probe, E32 inspector.
- [x] Stage 4D-3K, 3L, 3M, and 3N analyzers and executable-dependent tests.
- [x] Stage 4D-3K, 3L, 3M, and 3N findings reports.
- [x] Stage 3B BSP header probe.
- [x] E32 header/import inspector and relocation parser.
- [x] NGI factory DLL header/compression probe.
- [x] Legacy import ordinal and RTTI pointer-scan scripts preserved under `tools/recovered/legacy/`. Their original absolute paths are intentionally retained as historical provenance; they are not portable without path adaptation.
- [x] SIS container metadata and original-input hash/provenance note.
- [x] PKG-001 multipart SISX extractor, tests, findings report, and 47-file hash manifest.
- [x] PKG-002 SIS metadata/signature auditor, helper tests, and findings report.
- [x] Original-executable test result report.
- [x] GitHub Actions workflow; latest recorded workflow runs completed successfully.

## Pending migration from rebuild2 archive

- [ ] Historical recovered findings for Stage 3B and Stage 4.
- [ ] Analysis JSON/CSV datasets, including 4D-3K through 4D-3N machine-readable outputs.
- [ ] SIS extracted-file manifest CSV and remaining provenance inventories.
- [ ] Review and consolidate duplicate recovered scripts and reports.
- [ ] Revisit legacy scripts with hard-coded local paths and provide portable CLI replacements without changing their provenance.
- [ ] Final clean-checkout validation and tagged migration milestone.

## Test status

The rebuild2 archive was tested locally with the original executable available:
- 17 tests passed, 0 failed, 0 skipped.

The public GitHub Actions workflow has completed successfully on the migrated repository. Proprietary original game binaries are intentionally absent from the public repository, so binary-dependent tests are skipped in CI. The local 17/17 result and source-only CI result are different validation contexts and must not be conflated.

## Data and copyright boundary

The original SIS packages, executable, factory DLL, BAR/NGDAT archives, and extracted game assets remain local. Do not upload these copyrighted payloads to this public repository without clear distribution rights. Publish source tools, hashes, manifests, and original-independent research documentation instead.

## Recovery limitations

The rebuild2 archive is a cumulative partial recovery, not a complete restoration of former v1.8.0-dev. Original source modules for Stage 4D-2 and Stage 4D-3E through 3J remain missing. Never label reconstructed replacements as recovered original source.

## Package recovery — PKG-001

- [x] Parse the multipart N-Gage MIME container and identify both SIS packages.
- [x] Extract the Nokia metadata SIS (5 files) and Gameloft game SIS (42 files).
- [x] Verify all 47 extracted payloads against their controller-embedded SHA-1 digests.
- [x] Recover `!:\sys\bin\asphalt3.exe` (1,505,312 bytes) and confirm exact SHA-256 match with the established baseline: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`.
- [x] Recover the 12 BAR archives plus `trackobj.bar.ngdat` and the NGI factory DLL locally; do not publish these copyrighted payloads.
- [x] Add a portable SISX extractor, focused unit tests, PKG-001 report, and 47-row derived manifest.

**Validation:** SIS extraction reproduced locally with 3/3 parser unit tests passing and 47/47 embedded SHA-1 checks passing. SIS package-level CRC and signature/certificate trust remain outside this milestone.

## Package recovery — PKG-002

- [x] Decode both SISInfo records, versions, creation timestamps, install types, flags, language IDs, options, and target-device prerequisites.
- [x] Audit the 47 SISFileDescription entries and identify the common executable capability mask.
- [x] Parse the outer Nokia RetailerInfo XML and embedded N-Gage GamePackageMetadata XML.
- [x] Inventory the three logical GameParts and their content-ID groups; distinguish them from the two physical SIS MIME parts.
- [x] Verify both embedded SIS controller signatures using their included X.509 public keys.
- [x] Record certificate fingerprints and distinguish signature validity from certificate trust.
- [x] Recompute both SIS root CRC-16 fields for each SIS package. Metadata SIS matches both; game SIS has two unresolved mismatches.
- [x] Add metadata audit tool, focused helper tests, and PKG-002 findings report.

**Integrity caveat:** Game SIS controller/data root CRC values do not match the recomputed CRC-16/CCITT values, despite all 42 per-file SHA-1 values matching and the embedded controller signature verifying against its self-issued certificate. This discrepancy is unresolved; do not infer malicious modification without an independent SIS implementation and provenance evidence.

## Next batch

PKG-003: independently validate the game SIS root CRC calculation and map the three logical GameParts/CID groups to the extracted physical package contents. Then reconnect the verified E32 executable and local BAR/NGDAT payloads to the existing analysis stages. Keep all original game binaries and extracted assets local.


## Ghidra preparation — GH-001

- [x] Add Ghidra workflow and local project handling rules.
- [x] Add a read-only Ghidra program inventory exporter.
- [x] Audit the supplied original E32 header against its documented hash and size.
- [x] Correct the recovered relocation parser's BSS size from `0x674` to the header-reported `0x5000`.
- [x] Parse 6,338 code relocations and 13 data relocations with zero parser errors on the supplied executable.
- [x] Record the GH-001 evidence report at `docs/findings/GH001_E32_Header_and_Relocation_Audit.md`.
- [ ] Import the executable into Ghidra and verify the actual memory map, loader behavior, relocation handling, and ARM/Thumb state.
- [ ] Cross-check Stage 4D-3N target functions inside Ghidra.

The static audit is complete; Ghidra's actual loader/import behavior is not yet validated. The audit does not apply relocations or claim complete E32 loader emulation.


## Ghidra preparation — GH-002

- [x] Re-identify the supplied original executable by size and SHA-256.
- [x] Re-run the corrected E32 relocation parser: 6,338 code and 13 data relocation entries, zero parser errors.
- [x] Re-run the E32 import inspector: 12 DLL blocks and 403 raw import references.
- [x] Add `tools/recovered/asphalt3_e32_target_crosswalk.py` to export raw words for the entry point and four Stage 4D-3N research targets.
- [x] Record the byte-level crosswalk in `docs/findings/GH002_Static_Target_Crosswalk.md`.
- [ ] Import the executable into Ghidra and verify loader/memory-map configuration.
- [ ] Confirm ARM/Thumb state, function boundaries, references, and decompilation for the target addresses.

GH-002 remains a pre-Ghidra static preparation milestone. No Ghidra-generated function inventory or semantic confirmation is claimed.


## Ghidra preparation — GH-003

- [x] Reopen the rebuild2 recovery archive and inspect the supplied Stage 4D-3N ARM disassembly and helper trace.
- [x] Add a read-only ARM BL candidate cross-reference scanner at `tools/recovered/asphalt3_arm_bl_xref_candidates.py`.
- [x] Record confirmed local call paths and candidate raw-scan references in `docs/findings/GH003_ARM_Callgraph_and_Tree_Helper_Trace.md`.
- [x] Confirm from supplied disassembly: `0x590F0 -> 0x59500`, `0x59174 -> 0x5967C`, `0x59748 -> 0x59764`, and `0x5951C -> 0xF247C`.
- [ ] Confirm all raw-scan candidate callsites in Ghidra; linear scanning may include embedded data and literal pools.
- [ ] Inspect the complete `0x59764` body and establish its true function boundary/return.
- [ ] Confirm the ARM/Thumb state and Ghidra function/xref database against the exact imported program.

GH-003 currently provides a static candidate callgraph and a partial helper trace. It is not a Ghidra-generated CFG, and tree insertion/balancing/ownership semantics remain unresolved.


## Ghidra preparation — GH-004

- [x] Extract the original executable from the supplied rebuild2 recovery archive and verify its SHA-256 identity.
- [x] Generate an extended ARM disassembly covering the insertion helper and balancing helpers.
- [x] Trace the 32-byte node allocation path at `0x59AE4`.
- [x] Trace parent/child link writes and the state-byte update flow in `0x2334C`.
- [x] Identify two mirrored pointer-rewiring helpers at `0x234A0` and `0x234F0`.
- [x] Add `tools/recovered/stage4dn_tree_balance_audit.py` with 29 instruction fingerprints and 17 direct-call checks.
- [x] Add `tests/test_stage4dn_tree_balance.py`.
- [x] Record findings in `docs/findings/GH004_Red_Black_Tree_Insertion_and_Rebalance.md`.
- [ ] Verify the inferred function boundaries, ARM state, and xrefs in an actual Ghidra project.
- [ ] Inspect deletion repair and full tree lifecycle.
- [ ] Resolve the four 32-bit fields at node offset `+0x10..+0x1F` against archive metadata and callers.

GH-004 provides high-confidence static evidence of red-black-tree-style insertion fix-up. The color convention and node layout remain structural inferences, not recovered source declarations. No runtime invariants or Ghidra import behavior are claimed.


## Ghidra preparation — GH-005

- [x] Inspect the separate anchor/sentinel lifecycle around `0x22840–0x22928`.
- [x] Trace the 24-byte sentinel allocation and self-linked child pointers in the `0x22840` constructor path.
- [x] Identify the separate 36-byte sentinel-like allocation path at `0x22A64`; its complete field semantics remain unresolved.
- [x] Trace the non-empty clear path through `0x228CC` and recursive cleanup helper `0x22928`.
- [x] Confirm the recursive helper's right-child recursion, left-chain iteration, and per-node cleanup call.
- [x] Add `tools/recovered/stage4dn_tree_lifecycle_audit.py` and `tests/test_stage4dn_tree_lifecycle.py`.
- [x] Validate 24/24 instruction fingerprints and 7/7 direct BL targets against the exact original executable.
- [x] Correct the rotation direction labels in GH-004: `0x234A0` is right rotation; `0x234F0` is left rotation.
- [x] Record lifecycle findings in `docs/findings/GH005_Tree_Anchor_Lifecycle_and_Recursive_Cleanup.md`.
- [ ] Identify any individual-node deletion and red-black deletion-repair path.
- [ ] Verify all tree family boundaries and Ghidra function/xref data in a real imported project.

GH-005 confirms whole-tree cleanup, not single-node red-black deletion. The 24-byte sentinel, 36-byte sentinel-like object, and 32-byte insertion node remain separate observed allocation paths.


## Ghidra preparation — GH-006

- [x] Re-audit existing GH-004/GH-005 evidence before attempting single-node deletion claims.
- [x] Confirm current repository contains the prior static audit scripts and reports.
- [x] Add `tools/ghidra/Export_Asphalt3_GH006.py` to export memory blocks, target bytes, containing functions, disassembly, incoming references, and function inventory from an already-open Ghidra program.
- [ ] Run the exporter inside Ghidra 11.4.3 (or another recorded version) against a verified import of the exact executable.
- [ ] Compare exported memory blocks and target bytes with GH-001/GH-002.
- [ ] Use Ghidra-confirmed xrefs to locate callers and possible single-node unlink/delete paths.
- [ ] Inspect candidate deletion paths for parent/child rewiring, count decrement, node release, and any red-black deletion fix-up.

**Evidence limitation:** the original executable and rebuild2 archive are not mounted in the current working session, and no Ghidra runtime is available here. Therefore GH-006 has produced a reproducible Ghidra export script, not new binary-derived deletion findings. No claim is made that a single-node deletion routine exists or has been ruled out.
