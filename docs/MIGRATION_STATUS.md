# Migration Status — Project Street Rules

Last updated: 2026-12-01

## Canonical repository

This repository is the single source of truth for Asphalt 3: Street Rules — N-Gage 2.0.

Repository: https://github.com/yogiags56/Project-Street-Rules  
Default branch: main

## Verified repository state

- Repository is public and writable by the connected GitHub account.
- Initial README commit: 5790eed23e463504df8eae294763165f1d714c42.
- Repository initialization and first source migration commits have been created.

## Migration completed in this first batch

- [x] Canonical README and source-of-truth policy.
- [x] `.gitignore` excluding local game binaries, proprietary payloads, Python caches, and local build artifacts.
- [x] `CONTRIBUTING.md` with evidence/provenance labels and data-handling rules.
- [x] `docs/WORKFLOW.md` with local test and recovery instructions.
- [x] Core Python modules: `src/asphalt3/__init__.py`, `bar.py`, `bsp_probe.py`, and `e32_inspect.py`.
- [x] Core parser tests and Stage 4D-3N test.
- [x] Stage 4D-3N analyzer: `tools/stages/stage4dn_helper_trace.py`.
- [x] Stage 4D-3N findings report.
- [x] Initial GitHub Actions test workflow.

## Still pending migration

Workspace archive: `Asphalt3_NGage2_Recovery_Candidate_v1.9.0-dev-rebuild2.zip` (141 entries).

- [ ] Import remaining stage analyzers, especially Stage 4D-3K, 3L, and 3M.
- [ ] Import recovered scripts under `tools/recovered/`.
- [ ] Import full historical findings and roadmap documents.
- [ ] Import analysis JSON/CSV datasets and provenance manifests after review.
- [ ] Restore Stage 4D-3K/3L/3M tests after their analyzer modules are imported.
- [ ] Audit and remove duplicate/redundant recovered copies where appropriate.
- [ ] Run a clean CI validation and document actual results.

The original archive contains Python bytecode caches and the original executable/DLL. These are not part of the public source migration.

## Original game data and copyright boundary

Original payload archive: `Asphalt3_NGage_Original_Payload_Extracted.zip` (52 entries). It contains original SIS-extracted game assets, BAR/NGDAT archives, executable, DLL, and metadata.

Do not upload commercial game executables, SIS packages, BAR/NGDAT archives, extracted game art, music, or other copyrighted payloads to this public repository without a clear distribution right. Publish hashes, provenance manifests, extraction tooling, and original-independent analysis instead. The original game files remain local research inputs supplied by the user.

## Known recovery limitations

The v1.9.0-dev-rebuild2 archive is a cumulative partial recovery, not a complete restoration of the earlier v1.8.0-dev workspace. Historical source modules missing from that archive must remain marked as missing or reconstructed; they must not be represented as recovered originals.

## Next migration target

Import the Stage 4D-3K/3L/3M analyzers and their reports as the next coherent batch, then restore their tests and validate the complete suite with a locally supplied original executable.
