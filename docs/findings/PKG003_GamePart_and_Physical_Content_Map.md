# PKG-003 — GamePart metadata and physical archive cross-check

**Input:** user-supplied `Asphalt.3.Street.Rules.n-gage`  
**Branch:** `main`  
**Boundary:** extracted commercial binaries/assets remain local; this report publishes metadata, hashes, and structural findings only.

## 1. SIS extraction verification

The multipart container contains two `application/sis` parts: 46,566 bytes and 12,063,185 bytes. Re-parsing both SIS parts produced 5 Nokia metadata payloads and 42 Gameloft payloads. All 47 extracted payloads match their controller-embedded SHA-1 digests (47/47).

The recovered `!:\\sys\\bin\\asphalt3.exe` is 1,505,312 bytes and has SHA-256:

`7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`

This is an exact match to the established E32 analysis baseline.

## 2. Logical GameParts

The embedded `metadata.xml` declares three logical GameParts:

| GamePart ID | CID count | Main part | Protected | Master CID | Numeric range |
|---|---:|---|---|---|---|
| 163 | 50 | No | No | 12321 | 12321–12370 |
| 164 | 50 | Yes | Yes | 12371 | 12371–12420 |
| 165 | 50 | No | Yes | 12421 | 12421–12470 |

The 150 CIDs are all unique and form the contiguous interval 12321–12470. Within each GamePart, 25 odd CIDs appear first, followed by 25 even CIDs. This records metadata ordering only; it does not prove download sequence, storage order, or payload segmentation.

## 3. Physical archive inventory

The game SIS contains 13 archive payloads:

- `carsa.bar` — 154,327 bytes
- `carsb.bar` — 1,147,463 bytes
- `main.bar` — 1,220,554 bytes
- `sounds.bar` — 2,850,688 bytes
- `trackobj.bar.ngdat` — 196,585 bytes
- `tracksa.bar` — 198,766 bytes
- `tracksb.bar` — 532,649 bytes
- `tracksc.bar` — 795,341 bytes
- `tracksd.bar` — 975,578 bytes
- `trackse.bar` — 886,774 bytes
- `tracksf.bar` — 1,062,692 bytes
- `tracksg.bar` — 760,828 bytes
- `tracksh.bar` — 690,976 bytes

The 12 `.bar` names exactly match the manager table documented in Stage 4D-3L. The table order in that report is `main.bar`, `carsa.bar`, `carsb.bar`, `tracksa.bar` through `tracksh.bar`, then `sounds.bar`. `trackobj.bar.ngdat` is separate from that 12-entry table, matching the earlier static-analysis conclusion.

The SIS install order differs from the manager table order. This is not a discrepancy: installation order and runtime manager table order are distinct structures.

## 4. Three executable-like payloads

The SIS manifest contains `ASPHALT3.EXEv` (30,824 bytes), `asphalt3.exe` (1,505,312 bytes), and `ngifilemanagerfactory_2000afe3.dll` (245,419 bytes). Their presence in the install manifest is established; their exact runtime roles are not inferred here beyond the previously analyzed E32 executable and NGI factory DLL identities.

## 5. CID-to-file mapping limit

The package exposes logical CIDs and a physical SIS file manifest, but no explicit mapping from any CID to a SIS payload, BAR archive, or BAR entry. Therefore no CID-to-file relationships are asserted. A delivery index or another source explicitly binding CIDs to payloads is still required.

## 6. Root CRC caveat

CRC-16/XMODEM (polynomial 0x1021, initial value zero) over the complete padded serialized fields reproduces both stored checksums for the Nokia metadata SIS. For the Gameloft game SIS, the stored controller/data values remain different from the recomputed values. The discrepancy remains unresolved; do not treat it as proof of tampering or silently mark the game SIS checksum as valid.

## 7. Next work

PKG-004: compare all 12 BAR archives and the separate NGDAT payload against the earlier BAR parser findings. Validate the archive header count/size fields and compare entry names, lengths, and decoded resource totals with the historical 1,942-entry inventory. Keep any mismatches explicit and preserve the original archive files locally.
