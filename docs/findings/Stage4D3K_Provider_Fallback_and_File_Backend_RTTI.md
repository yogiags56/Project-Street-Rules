# Stage 4D-3K — Provider fallback, CFileS wrapping, and file-backend RTTI

**Scope:** static reverse engineering only. No game binary or resource was modified.

## Input identity

- File: `asphalt3.exe`
- Size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- E32 code file offset: `0x9C`; code base: `0x8000`; code size: `0x160C30`
- VA mapping: `file_offset = 0x9C + (VA - 0x8000)`

## CFileManagerS fallback path

At VA `0xE1F50`, the wrapper reads the wrapped interface pointer from `this + 0x08`, dispatches through vtable slot `+0x44`, and returns a non-null result. If null, it tries slot `+0x50`. If that also returns null, it allocates a 788-byte fallback object, initializes fields including `+0x204`, `+0x208`, and `+0x20C`, then calls helper `0xE6688`. The helper result is compared with numeric value 32, and the fallback object is released through the observed cleanup path.

The source-level names and exact signatures of slots `+0x44` and `+0x50` remain unknown.

## CFileS construction

At `0xE6688`, one selected switch branch calls `0xF00E4`. That path validates pointers, dispatches through the supplied interface's slot `+0x50`, allocates 40 bytes when the returned pointer is non-null, and calls constructor `0xF06A4` with that pointer. It writes the wrapper through an output parameter and returns raw numeric status values 32 (observed success), 49 (null interface), and 50 (invalid argument). Symbolic enum names are unknown.

This establishes that this fallback branch can construct a `CFileS` proxy around an interface pointer. It does not establish that every `E6688` branch does so.

## CFileS object layout

Constructor `0xF06A4` installs primary vtable address point `0x001525A8` at object `+0x00`, secondary address point `0x00152614` at `+0x04`, stores the incoming wrapped-interface pointer at `+0x0C`, and clears fields `+0x10` through `+0x24` in four-byte increments.

## File-backend RTTI

The executable contains RTTI records for `A_IFile`, `CArchivedFile`, `CSymbianFile`, `CStreamBuffer`, and `CArchivedFileManager`. The records for the first three derived classes share the `A_IFile` base pointer:

```text
A_IFile
├── CArchivedFile
├── CSymbianFile
└── CStreamBuffer
```

This is an RTTI-derived relationship, not proof of runtime instantiation or which class the provider returns. `CArchivedFileManager` has RTTI, but its base pointer was not yet confidently resolved.

## Established / unresolved

Established: `CFileManagerS` tries slots `+0x44` and `+0x50`; one fallback branch obtains an interface through slot `+0x50` and constructs a 40-byte `CFileS` proxy; the proxy stores the pointer at `+0x0C`; the three named file backends share `A_IFile` as RTTI base.

Unresolved: exact slot names/signatures; concrete runtime class behind the returned pointer; whether it is one of the three `A_IFile` classes; whether `ngi::IFile` is directly connected to `A_IFile`; whether this exact path serves main/track BAR or `trackobj.bar.ngdat`; and the source-level base class of `CArchivedFileManager`.

## Validation

The checker validates 31 ARM instruction words, 2 vtable-address literals, and 5 RTTI records against the exact original executable. Original-input run: 2 tests passed, 0 failed, 0 skipped. Source-only run: both tests skipped because the original executable is excluded from source-only packages.

This is a sparse fingerprint validator, not a full disassembler, CFG recovery, or runtime test.

## Next stage — 4D-3L

Resolve the manager RTTI chain, trace constructors and candidate virtual methods for the `A_IFile` classes, compare their method shapes with `CFileS` dispatch and known stream routines, and claim BAR/NGDat linkage only when directly demonstrated.

**Status:** static provider fallback and RTTI mapping advanced; runtime class identity and BAR/NGDat linkage unresolved.
