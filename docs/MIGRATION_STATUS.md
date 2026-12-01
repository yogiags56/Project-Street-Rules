# Migration Status — Project Street Rules

Last updated: 2026-12-01

## Canonical repository

https://github.com/yogiags56/Project-Street-Rules  
Default branch: `main`

## Completed in GitHub

- [x] Canonical README, repository policy, `.gitignore`, contribution guide and workflow instructions.
- [x] Core Python modules: BAR parser, BSP header probe, E32 inspector.
- [x] Stage 4D-3K analyzer and its executable fingerprint test.
- [x] Stage 4D-3L analyzer and tests.
- [x] Stage 4D-3M analyzer and tests.
- [x] Stage 4D-3N analyzer, test, and findings report.
- [x] Stage 4D-3K, 3L, and 3M findings reports.
- [x] GitHub Actions workflow for Python unit tests.
- [x] Explicit policy to keep original game payloads out of the public repository.

## Pending migration from rebuild2 archive

- [ ] Remaining Stage 3B / Stage 4 tools and recovered source scripts.
- [ ] Historical findings reports and roadmap/recovery audit.
- [ ] Analysis JSON/CSV datasets and SHA-256/provenance manifests.
- [ ] Stage 4D-1 and Stage 4D-2 source-independent data.
- [ ] Review recovered scripts for duplicate or obsolete copies.
- [ ] Final clean checkout test and CI run.

## Test status

The rebuild2 archive was tested locally with the original executable available:
- 17 tests passed, 0 failed, 0 skipped.

Source-only run:
- 6 passed, 11 skipped, 0 failed.
- Skips are original-executable fingerprint checks; the proprietary binary is not in the public repository.

These results are from the local rebuild2 workspace, not yet a clean checkout of the GitHub repository. CI status must be checked independently.

## Data and copyright boundary

The original SIS packages, executable, factory DLL, BAR/NGDAT archives, and extracted game assets remain local. Do not upload these copyrighted payloads to this public repository without clear distribution rights. Publish source tools, hashes, manifests, and original-independent research documentation instead.

## Recovery limitations

The rebuild2 archive is a cumulative partial recovery, not a complete restoration of former v1.8.0-dev. Original source modules for Stage 4D-2 and Stage 4D-3E through 3J remain missing. Never label reconstructed replacements as recovered original source.

## Next batch

Import recovered Stage 3B / Stage 4 scripts, historical reports, analysis datasets and provenance manifests, then validate from a fresh clone.
