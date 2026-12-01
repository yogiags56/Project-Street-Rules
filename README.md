# Asphalt 3: Street Rules — N-Gage 2.0

Canonical repository for the Asphalt 3: Street Rules reverse-engineering project.

## Source of truth

This repository is the authoritative home for project source code, reverse-engineering notes, binary-analysis tooling, tests, provenance manifests, and the roadmap. Chat conversations and downloadable ZIP files are not the source of truth.

## Current baseline

- Recovery workspace: `v1.9.0-dev-rebuild2`
- Latest documented analysis: Stage 4D-3N
- Previous stages: 4D-3K, 4D-3L, and 4D-3M
- Focus: reverse engineering the original N-Gage/Symbian game
- Native engine reconstruction and Android ARM64 port remain deferred.

## Current research roadmap\n\nSee [docs/ROADMAP_CURRENT.md](docs/ROADMAP_CURRENT.md) for the active reverse-engineering stages and [docs/MIGRATION_STATUS.md](docs/MIGRATION_STATUS.md) for migration progress.\n\n## Repository policy

1. Commit source and documentation in small, verifiable increments.
2. Preserve original recovered files separately from reconstructed code.
3. Record SHA-256 hashes and provenance for every imported original binary/resource.
4. Never overwrite an original artifact with a modified or reconstructed copy.
5. Keep large original game payloads in a documented artifact strategy; do not silently omit them.
6. Run the test suite before each milestone commit and record skipped tests explicitly.

## Migration status

See [docs/MIGRATION_STATUS.md](docs/MIGRATION_STATUS.md) for the initial migration inventory and outstanding transfer work.
