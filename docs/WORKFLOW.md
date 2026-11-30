# Development Workflow

## Local setup

Use Python 3.10+ unless a project file specifies otherwise.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
```

The current recovered baseline primarily uses the Python standard library.

## Tests

```bash
PYTHONPATH=src:tools/stages:tools/recovered python -m unittest discover -s tests -v
```

Some binary fingerprint tests require the original Asphalt 3 executable. That executable is intentionally excluded from this public repository. When absent, report skipped tests rather than treating them as passes.

## Stage progression

Each reverse-engineering stage should include:
- analyzer/tool source;
- deterministic test(s);
- JSON/CSV machine-readable findings where useful;
- a Markdown report with evidence, unknowns, and next steps;
- provenance/hash data for source binaries.

## Resume after a lost conversation

Start with:
1. `README.md`
2. `docs/MIGRATION_STATUS.md`
3. `docs/ROADMAP_CURRENT.md` (once imported)
4. latest `docs/findings/Stage*.md`
5. latest test result under `docs/`

The repository, not chat history, defines the current project state.
