# GH-005 — Tree Anchor Lifecycle and Recursive Cleanup

## Scope and provenance

This is a static ARM-state analysis of the original executable recovered from the rebuild2 archive.

- Size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`
- Code mapping: `file_offset = 0x9C + (VA - 0x8000)`
- Disassembly source: exact code bytes, independently disassembled as ARMv5TE with LLVM objdump.
- This is not a Ghidra import or runtime test.

## 1. Separate tree-anchor lifecycle family

The executable contains a tree-anchor construction/cleanup path around `0x22840–0x22928`. Do not automatically equate its sentinel allocation with the 32-byte insertion-node allocation described in GH-004.

### Constructor at 0x22840

Observed operations:

1. Initializes the anchor's first pointer field to null.
2. Requests a 24-byte allocation for the sentinel/header node.
3. Stores the sentinel pointer in the anchor.
4. Sets the anchor count at `+0x04` to zero.
5. Calls `0x23608` to initialize the sentinel:
   - state byte at sentinel `+0x00` becomes zero;
   - parent-like field `+0x04` becomes zero;
   - left/right links at `+0x08` and `+0x0C` point back to the sentinel.

This describes a 24-byte sentinel allocation in this constructor path. It is distinct from the 32-byte insertion-node request at `0x59B38` / `0x59BC0`.

### Related constructor at 0x22A64

A nearby constructor allocates 36 bytes and calls `0x232A8` to initialize its sentinel-like node. The 36-byte request is direct evidence of a separate layout/path. GH-005 does not merge it with the 24-byte or 32-byte structures.

## 2. Clear/destruction entry at 0x228CC

The routine first checks the anchor count at `+0x04`. If zero, it returns without descending into the tree.

For a non-empty anchor it:
- obtains the root through the anchor's sentinel/header structure;
- invokes `0x22928` on the root node;
- restores the sentinel/header relationship;
- resets the anchor count to zero.

The exact public class/method identity is unknown. The observed behavior is consistent with clearing a tree container.

## 3. Recursive node cleanup at 0x22928

The recursive helper takes the anchor/context and a node pointer. Its observed order is:

1. Read the node's right child from `+0x0C`.
2. Recursively process that right child.
3. Obtain the address of the left-child link through helper `0x23220` (node `+0x08`) and load the left child.
4. Release the current node through the recovered cleanup wrapper `0xCD1CC`.
5. Continue iteratively with the saved left child, repeating the right-subtree recursion before releasing each node on the left chain.

This is a post-order cleanup pattern: the right subtree is handled recursively, while the left spine is traversed iteratively. The helper uses the sentinel/header context to terminate traversal. It is a whole-tree cleanup path; it is not evidence of a per-node red-black deletion/fix-up algorithm.

## 4. Related node accessors and sentinel helpers

The surrounding code includes small helpers that return node-field addresses or traverse sentinel relationships:

- `0x23208`: returns the address at object `+0x08`.
- `0x23220`: returns the address at object `+0x08`.
- `0x232A8`: initializes a sentinel-like node with state byte zero, parent-like field zero, and self-linked child fields.
- `0x23608`: initializes the corresponding sentinel form for the 24-byte constructor path.
- `0x23630`: returns the address at object `+0x0C`.
- `0x2363C`: return-only stub in the inspected bytes; no behavior is inferred.
- `0x23658`: returns the address at object `+0x04`.

These labels are address-based descriptions, not recovered source names.

## 5. Layout separation

| Path | Allocation size observed | What can be stated |
|---|---:|---|
| GH-004 insertion node | 32 bytes | State byte, parent/child links, four-word record copied at `+0x10` |
| Constructor at `0x22840` sentinel | 24 bytes | Sentinel/header with state byte and self-linked child pointers |
| Constructor at `0x22A64` sentinel-like node | 36 bytes | Separate initialization path; full field semantics not established |

The fact that related paths use common pointer offsets does not prove identical allocation sizes or object types.

## 6. Deletion vs. clearing distinction

GH-005 establishes recursive whole-tree cleanup and count reset. It does **not** establish the algorithm for removing one selected node while preserving red-black invariants.

The existing insertion fix-up routine at `0x2334C` is confirmed as a red-black insertion-repair pattern. A deletion-repair routine has not yet been identified from this trace. The next task is to trace callers of the 32-byte node family and determine whether a separate unlink-and-rebalance path exists.

## Static fingerprint validation

New checker: `tools/recovered/stage4dn_tree_lifecycle_audit.py`  
Test: `tests/test_stage4dn_tree_lifecycle.py`

The checker was run against the exact original executable:

- 24/24 instruction-word fingerprints matched.
- 7/7 direct ARM BL targets matched.
- Executable size and SHA-256 matched the project baseline.

The original executable remains local and is supplied to the test with `ASPHALT3_EXE`.

## Status

- Exact executable identity: verified.
- 24-byte sentinel constructor path: statically traced.
- Separate 36-byte sentinel-like constructor path: allocation and initializer call observed; full layout unresolved.
- Recursive right/left child cleanup and node release: statically traced.
- Whole-tree count reset: statically traced.
- Single-node deletion repair: not yet identified.
- Ghidra loader/function/xref confirmation: pending.
- Runtime behavior: not tested.
