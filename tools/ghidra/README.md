# Ghidra helper scripts

These scripts are optional research utilities. They do not patch, modify, or redistribute the game executable.

## ExportProgramInventory.py

Run from Ghidra's Script Manager against the currently open program. It exports:
- memory block names, start/end addresses, and permissions;
- discovered function names and entry points;
- defined data entries with string values, where available.

Choose an output CSV path when prompted. Treat function names as Ghidra analysis labels, not verified semantic names. The export is a snapshot of the current program and analysis state.

The script uses Ghidra's Java APIs through the script environment and avoids project-specific paths. It does not configure E32 loading, create memory blocks, apply relocations, or infer ARM/Thumb mode. Complete the memory-map audit in [docs/GHIDRA_WORKFLOW.md](../../docs/GHIDRA_WORKFLOW.md) first.
