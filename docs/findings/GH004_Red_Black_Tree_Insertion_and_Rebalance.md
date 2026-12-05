# GH-004 — Ordered Tree Insertion and Rebalance Trace

## Scope and provenance

This report expands the Stage 4D-3N trace using the original executable extracted from the supplied rebuild2 recovery archive. The executable is identified by:

- Size: 1,505,312 bytes
- SHA-256: `7c36dc2086912c88d05b8009ce6e9c6e9b110ee9fd2df998bcbd3622578ea27c`

The code segment mapping is `file_offset = 0x9C + (VA - 0x8000)`. Additional disassembly was generated from the exact code bytes with LLVM's ARMv5TE disassembler. This is independent static disassembly, not a Ghidra project/import.

## 1. Node allocation and layout

At `0x59AE4`, the insertion helper requests `0x20` bytes from the allocator wrapper. It then copies four 32-bit words from the supplied record into the new allocation at offset `+0x10), and initializes child links.

Observed node layout:

| Offset | Observed use | Confidence |
|---|---|---|
| `+0x00` | One-byte state/color field | High |
| `+0x01..+0x03` | Not identified | Unknown |
| `+0x04` | Parent pointer | High |
| `+0x08` | Left child pointer | High |
| `+0x0C` | Right child pointer | High |
| `+0x10..+0x1F` | Four copied 32-bit words; first word participates in key comparison | High |

The allocator request establishes a 32-byte allocation for this node path. The first word at `+0x10` is passed to the comparator; the remaining three words are copied as part of the record, but their semantic roles are not established.

## 2. Insertion helper at 0x59AE4

The helper receives the anchor/header and insertion context. It checks the comparison result against the candidate parent and then allocates a 32-byte node on the insertion path.

The observed write sequence:
- stores the new node pointer in either parent offset `+0x08` or `+0x0C`;
- updates the relevant header/root link when inserting at an edge;
- stores the parent pointer at node offset `+0x04`;
- initializes the new node's left and right links at `+0x08` and `+0x0C` to null;
- copies the four-word record to node offset `+0x10);
- invokes the balancing routine at `0x2334C`;
- increments the tree count stored in the anchor/header at offset `+0x04`.

The count update is observed as a load, increment by one, and store. Its exact owning class is not known.

## 3. Rebalance routine at 0x2334C

The routine exhibits the characteristic control flow of red-black tree insertion repair:

1. A new node's state byte is initialized to zero.
2. The routine walks parent/grandparent relationships.
3. It inspects the uncle node's state byte.
4. In the uncle-red branch, parent and uncle are recolored to one and grandparent to zero, then repair continues upward.
5. In the uncle-black branch, it uses one of two pointer-rewiring helpers, depending on whether the parent/node relationship is left- or right-oriented.
6. At the exit, the root/header node's state byte is written as one.

This pattern is strong structural evidence for red-black insertion fix-up. The inferred convention is `0 = red` and `1 = black`, based on new-node initialization, recoloring, and root finalization.

## 4. Rotation helpers

Two helpers perform reciprocal pointer rewiring:

- `0x234A0`: promotes the old node's left child (`node[+0x08]`), transfers that child's right subtree into the old node's left link, reconnects the old parent/header link, and attaches the old node as the promoted child's right child. This is a **right rotation**.
- `0x234F0`: promotes the old node's right child (`node[+0x0C]`), transfers that child's left subtree into the old node's right link, reconnects the old parent/header link, and attaches the old node as the promoted child's left child. This is a **left rotation**.

These helpers contain direct pointer writes to the node offsets identified above. Their rotation direction descriptions refer to the observed pointer topology, not source-level function names.

## 5. Static validation

New checker: `tools/recovered/stage4dn_tree_balance_audit.py`

Test: `tests/test_stage4dn_tree_balance.py`

Executed against the exact original executable:

- 29/29 instruction-word fingerprints matched.
- 17/17 direct ARM BL target checks matched.
- All combined checker assertions passed.
- Python bytecode compilation passed.

The executable itself remains excluded from the repository. The test uses `ASPHALT3_EXE` to point to a local copy.

## 6. What this establishes — and what it does not

**Established with high confidence from static instruction flow:**
- 32-byte node allocation on the insertion path.
- Parent/left/right pointer fields at `+0x04/+0x08/+0x0C).
- State/color byte at `+0x00).
- Four-word copied record at `+0x10).
- Recoloring and two mirrored rotation helpers.
- Red-black-tree-style insertion repair.

**Still unresolved:**
- Exact source-level class and method names.
- Exact meanings/types of the four words at `+0x10..+0x1F).
- Whether all tree operations share precisely this node type.
- Deletion repair behavior and full tree lifecycle.
- Runtime invariants, ownership, and failure handling.
- Ghidra import, function boundary, and xref confirmation.

No AVL or Red-Black claim should be promoted to a source-level class identity. The structural inference is red-black tree insertion fix-up, not a recovered original class declaration.

## Status

GH-004 static insertion/rebalance trace: complete for the observed insertion path. Ghidra confirmation and runtime validation remain pending.


## GH-005 cross-check correction

A full independent disassembly of the helper bodies confirms the rotation direction labels above: `0x234A0` is a right rotation and `0x234F0` is a left rotation. Earlier wording in this report had those directions reversed; this correction supersedes it.

The same executable also contains a separate tree-anchor lifecycle in the `0x22840–0x22928` region. Its node allocation size and object layout must not be silently merged with the 32-byte node path documented here. GH-005 documents that separate lifecycle.
