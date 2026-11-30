# Migration Status — Project Street Rules

Last updated: 2026-12-01

## Canonical repository

This repository is the single source of truth for Asphalt 3: Street Rules — N-Gage 2.0.

Repository: https://github.com/yogiags56/Project-Street-Rules
Default branch: main

## Verified repository state

- Repository exists and is public.
- Push permission is available to the connected GitHub account.
- Initial README commit: 5790eed23e463504df8eae294763165f1d714c42.
- The repository was empty before initialization.

## Incoming baseline

Workspace archive: `Asphalt3_NGage2_Recovery_Candidate_v1.9.0-dev-rebuild2.zip`

- 141 archive entries.
- Includes Python source, stage analyzers, tests, documentation, JSON/CSV analysis, and derived graphics.
- Contains original game executable and factory DLL. These are not to be published in this public repository.
- Contains generated Python bytecode caches; these must be excluded.

Original payload archive: `Asphalt3_NGage_Original_Payload_Extracted.zip`

- 52 archive entries.
- Contains original SIS-extracted game assets, BAR/NGDAT archives, executable, DLL, and metadata.
- Do not upload copyrighted game binaries or assets to this public repository without a clear distribution right.
- Preserve the local archive as a recovery input. Publish only extraction tooling, hashes, provenance manifests, and factual analysis reports.

## Migration phases

### Phase 0 — Repository initialization
- [x] Verify repository and permissions.
- [x] Create canonical README.
- [ ] Add contribution and data-handling policy.

### Phase 1 — Source and tooling
- [ ] Import `src/asphalt3/`.
- [ ] Import `tools/stages/` and `tools/recovered/`.
- [ ] Remove `__pycache__/` and all `.pyc` files.
- [ ] Add dependency and test instructions.
- [ ] Run tests in a clean environment.

### Phase 2 — Documentation and analysis
- [ ] Import roadmap and recovery audit.
- [ ] Import Stage 4D-3K, 3L, 3M, and 3N reports.
- [ ] Import analysis JSON/CSV and disassembly text after reviewing for embedded proprietary payload.
- [ ] Preserve original-vs-reconstructed provenance labels.

### Phase 3 — Original-data provenance
- [ ] Publish SHA-256 manifests and SIS extraction metadata.
- [ ] Document local-only original executable/DLL and game payload locations.
- [ ] Add reproducible instructions for users to supply their own legally obtained game files.
- [ ] Do not commit original game BAR/NGDAT archives or extracted copyrighted media.

### Phase 4 — CI and maintenance
- [ ] Add GitHub Actions test workflow.
- [ ] Record test results and skipped tests per commit.
- [ ] Tag stable research milestones.
- [ ] Keep this document updated after each migration batch.

## Known limitations

The v1.9.0-dev-rebuild2 archive is a cumulative partial recovery, not a complete restoration of the earlier v1.8.0-dev workspace. Missing historical source modules must remain marked as missing or reconstructed; they must not be represented as recovered originals.
