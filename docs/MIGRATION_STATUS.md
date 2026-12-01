# Migration Status — Project Street Rules

Last updated: 2026-12-01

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

## Next batch

Migrate the machine-readable analysis datasets and remaining Stage 3B/Stage 4 reports, then produce a clean migration snapshot and tag it only after all repository files have been verified.
