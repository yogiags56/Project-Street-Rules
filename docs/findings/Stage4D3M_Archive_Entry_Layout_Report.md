# Stage 4D-3M — Archive entry layout and bounded stream reads

**Status:** complete for the observed static path; field semantics remain partly unknown.

## Input identity

- Original `asphalt3.exe`: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- Code file offset `0x9C`; code base `0x8000`
- VA mapping: `0x9C + (VA - 0x8000)`

## Entry calculation and initialization

At `0x59020`, the manager computes `manager + (index << 5)`, adds four, and clears exactly 32 bytes. Entry base is therefore `manager + index*32 + 4`.

| Offset | Observed value/use | Semantic status |
|---|---|---|
| +0x00 | zeroed | unknown |
| +0x04 | second 32-bit header word | unknown |
| +0x08 | first word plus 8 | derived boundary/offset candidate |
| +0x0C | first 32-bit word; used as bounded-read byte count | byte-count use observed |
| +0x10 | pointer returned by `0xCD168` | destination-buffer candidate |
| +0x14 | auxiliary structure/list anchor passed to `0x5967C` | exact type unknown |
| +0x18 | second word of copied three-word record | unknown |
| +0x1C | third word of copied three-word record | unknown |

## Stream-read path

The initializer calls factory `0x126DC` with flags `0x13`, size-like query `0x12FBC`, and helper `0x1308C` to read two 32-bit values. `0x1308C` calls bounded reader `0x12D68` with count four. The first header word is used as the byte count for a later bounded read into the allocation returned by `0xCD168`. After reading, the factory object is passed to `0x12924`, then `0x59500` processes the buffer in place.

Helper `0x5967C` receives the pointer at entry `+0x14` and a local three-word record. It returns a destination pointer, and the caller copies the three words there. Exact record semantics are unresolved.

## Size-like query

`0x12FBC` checks object fields `+0x08` and `+0x10`, returns values at `+0x0C` or `+0x14`, or dispatches through vtable slot `+0x1C`. It is a size-like query by use; no source-level name is assigned.

## Validation

21/21 sparse instruction fingerprints and 8/8 direct BL targets matched the original executable. The checker validates selected static instruction paths only; no runtime/emulator execution was performed.

## Next stage — 4D-3N

Trace allocation helper `0xCD168`, transform helper `0x59500` / `0xF247C`, and auxiliary tree helper `0x5967C`; compare observed structures against BAR data; do not assign class or field semantics without direct evidence.
