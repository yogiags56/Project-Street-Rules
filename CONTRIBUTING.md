# Contributing

## Project rules

1. Work from the `main` branch unless a task explicitly uses a feature branch.
2. Keep changes small and commit them with descriptive messages.
3. Run the available test suite before committing.
4. Record exact commands and outcomes, including skipped tests.
5. Mark reconstructed code and inferred structures explicitly.
6. Never label inferred function names, class names, or field semantics as confirmed facts.
7. Preserve original files as immutable evidence; do not overwrite them with patched copies.

## Handling original game data

This is a public reverse-engineering research repository. Do not commit commercial game executables, SIS packages, BAR/NGDAT archives, extracted game art, music, or other copyrighted payloads. Store hashes, offsets, manifests, scripts, and original-independent analysis instead. Contributors should use their own legally obtained copies locally.

## Evidence labels

Use these terms consistently:
- **Recovered original** — exact source or artifact recovered from an original archive, with provenance.
- **Observed** — directly measured from a supplied binary or resource.
- **Inferred** — interpretation supported by evidence but not proven.
- **Reconstructed** — newly authored replacement for missing historical source.
- **Unverified** — not yet independently validated.
