# Stage 4D-3L — CArchivedFileManager and the 12-BAR loading path

**Scope:** static reverse engineering of the original Symbian E32 executable. No game binary or resource was modified.

## Input identity

- `asphalt3.exe`: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- Code file offset `0x9C`; code base `0x8000`
- Data file offset `0x160CCC`; data base `0x400000`

## RTTI base chain

The `CArchivedFileManager` typeinfo is at VA `0x1451B0`; its name pointer `0x145198` resolves to `20CArchivedFileManager`, and its base pointer is `0x1451EC`. The chain is:

```text
CArchivedFileManager
└── CSingleton<1, CArchivedFileManager>
    └── CSingletonNoAutoConstruct<1, CArchivedFileManager>
        └── ISingleton
```

The manager primary vtable address point is `0x145190`; the preceding typeinfo pointer is `0x1451B0`. The first two entries are `0x58C84` and `0x58E38`. Both contain similar cleanup loops; source-level virtual method names are not assigned.

## Twelve 32-byte entries and exact BAR name table

The construction path at `0x58790` initializes 12 entries with a 32-byte stride and calls `0x59008` for each index. The initializer loads the pointer table at data VA `0x403C20`. Its entries, in order, are:

1. `main.bar`
2. `carsa.bar`
3. `carsb.bar`
4. `tracksa.bar`
5. `tracksb.bar`
6. `tracksc.bar`
7. `tracksd.bar`
8. `trackse.bar`
9. `tracksf.bar`
10. `tracksg.bar`
11. `tracksh.bar`
12. `sounds.bar`

`trackobj.bar.ngdat` is not in this table and remains a separate provider path.

## Factory and bounded-reader linkage

The instruction flow at `0x59008` shows:
- entry address: `manager + index * 32 + 4`;
- archive name loaded from the 12-pointer table;
- shared factory `0x126DC` called with observed flags `0x13`;
- size-like query `0x12FBC`;
- helper `0x1308C` for stream/interface operations;
- bounded reader `0x12D68`.

The calls to `0x126DC` and `0x12D68` directly connect the manager's 12-BAR initialization path to the previously traced shared resource factory and bounded reader.

Earlier analysis established that one `CFileS` fallback branch also calls factory `0x126DC`. This proves both paths use the same factory entry point; it does not prove the BAR manager receives a `CFileS` object or that every BAR read passes through that wrapper.

## Validation

- 10 selected ARM instruction fingerprints: matched.
- 4 RTTI records: valid.
- 12 archive-name pointers: resolved and matched expected order.
- Manager vtable typeinfo pointer: matched.
- Original-input tests: 3 passed, 0 failed.
- No emulator/runtime execution.

## Remaining questions

Concrete interface implementation returned by `0x126DC`; whether `CFileS` wraps that interface in this path; exact semantics of `0x1308C`, `0x12FBC`, and status values; complete `trackobj.bar.ngdat` path; and full entry layout.

**Status:** `CArchivedFileManager` is established as the initializer for the exact twelve BAR archives and its path is directly connected to the shared factory and bounded reader. Concrete `CFileS` involvement remains unproven.
