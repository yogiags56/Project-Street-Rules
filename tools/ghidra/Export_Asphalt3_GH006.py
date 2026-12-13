#@category Asphalt3
#@menupath Tools.Asphalt3.Export GH-006 Ghidra Evidence
# Export a reproducible inventory from an already-imported Asphalt 3 E32 program.
# Compatible with Ghidra's bundled Jython 2.7 scripting environment.
#
# IMPORTANT:
# - This script does not load or configure an E32 executable.
# - Run only after the GH-001 memory map has been manually checked.
# - Output addresses are interpreted in the current program address space.
# - A missing address or reference is reported as missing, never guessed.

import os
import csv
from ghidra.program.model.address import Address

TARGETS = [
    ("entry_point", 0xEA2A8),
    ("allocator_candidate", 0xCD168),
    ("transform_candidate", 0x59500),
    ("tree_lookup_candidate", 0x5967C),
    ("tree_update_helper_candidate", 0x59764),
    ("tree_insert_helper_candidate", 0x59AE4),
    ("tree_rebalance_candidate", 0x2334C),
    ("rotation_candidate_right", 0x234A0),
    ("rotation_candidate_left", 0x234F0),
    ("tree_anchor_constructor_candidate", 0x22840),
    ("tree_clear_candidate", 0x228CC),
    ("tree_recursive_cleanup_candidate", 0x22928),
    ("libc_veneer_candidate", 0xF247C),
]

def addr(value):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value)

def safe_text(value):
    if value is None:
        return ""
    return str(value).replace("\r", " ").replace("\n", " ")

def containing_function(address):
    return currentProgram.getFunctionManager().getFunctionContaining(address)

def block_for(address):
    return currentProgram.getMemory().getBlock(address)

def bytes_at(address, count):
    result = []
    memory = currentProgram.getMemory()
    for i in range(count):
        b = memory.getByte(address.add(i)) & 0xff
        result.append("%02X" % b)
    return " ".join(result)

def disassembly_at(address, max_instructions):
    listing = currentProgram.getListing()
    instruction = listing.getInstructionAt(address)
    rows = []
    if instruction is None:
        return rows
    count = 0
    while instruction is not None and count < max_instructions:
        rows.append("%s | %s | %s" % (
            instruction.getAddress(),
            instruction.getMnemonicString(),
            safe_text(instruction)))
        instruction = listing.getInstructionAfter(instruction.getAddress())
        count += 1
    return rows

def write_csv(path, header, rows):
    handle = open(path, "wb")
    try:
        writer = csv.writer(handle)
        writer.writerow(header)
        for row in rows:
            writer.writerow([safe_text(x) for x in row])
    finally:
        handle.close()

out_dir = askDirectory("Choose GH-006 evidence output folder", "Export")
if out_dir is None:
    printerr("GH-006 export cancelled.")
    exit()

out_path = out_dir.getAbsolutePath()
memory_rows = []
for block in currentProgram.getMemory().getBlocks():
    memory_rows.append([
        block.getName(),
        block.getStart(),
        block.getEnd(),
        block.getSize(),
        block.isInitialized(),
        block.isRead(),
        block.isWrite(),
        block.isExecute(),
        block.isVolatile()
    ])
write_csv(os.path.join(out_path, "gh006_memory_blocks.csv"),
          ["name", "start", "end", "size", "initialized", "read", "write", "execute", "volatile"],
          memory_rows)

target_rows = []
xref_rows = []
disassembly_rows = []
function_rows = []
fm = currentProgram.getFunctionManager()
rm = currentProgram.getReferenceManager()

for label, va in TARGETS:
    target = addr(va)
    block = block_for(target)
    function = fm.getFunctionAt(target)
    containing = containing_function(target)
    present = currentProgram.getMemory().contains(target)
    raw = bytes_at(target, 16) if present else ""
    target_rows.append([
        label, "0x%08X" % va, present,
        block.getName() if block else "",
        raw,
        function.getName() if function else "",
        containing.getName() if containing else "",
        containing.getEntryPoint() if containing else ""
    ])

    for reference in rm.getReferencesTo(target):
        source = reference.getFromAddress()
        source_function = containing_function(source)
        xref_rows.append([
            label, target, source, reference.getReferenceType(),
            source_function.getName() if source_function else "",
            source_function.getEntryPoint() if source_function else ""
        ])

    for line in disassembly_at(target, 24):
        disassembly_rows.append([label, "0x%08X" % va, line])

function_iterator = fm.getFunctions(True)
while function_iterator.hasNext():
    function = function_iterator.next()
    body = function.getBody()
    function_rows.append([
        function.getName(),
        function.getEntryPoint(),
        body.getNumAddresses(),
        function.isThunk(),
        function.getCallingConventionName(),
        function.getSignature()
    ])

write_csv(os.path.join(out_path, "gh006_targets.csv"),
          ["label", "va", "memory_present", "memory_block", "first_16_bytes",
           "function_at", "containing_function", "containing_function_entry"],
          target_rows)
write_csv(os.path.join(out_path, "gh006_xrefs_to_targets.csv"),
          ["target_label", "target", "from_address", "reference_type",
           "source_function", "source_function_entry"],
          xref_rows)
write_csv(os.path.join(out_path, "gh006_disassembly.csv"),
          ["target_label", "target_va", "instruction"],
          disassembly_rows)
write_csv(os.path.join(out_path, "gh006_function_inventory.csv"),
          ["name", "entry", "body_address_count", "is_thunk",
           "calling_convention", "signature"],
          function_rows)

summary = os.path.join(out_path, "GH006_README.txt")
handle = open(summary, "w")
try:
    handle.write("GH-006 Ghidra evidence export\n")
    handle.write("==============================\n")
    handle.write("Program: %s\n" % currentProgram.getName())
    handle.write("Language: %s\n" % currentProgram.getLanguageID())
    handle.write("Compiler: %s\n" % currentProgram.getCompilerSpec().getCompilerSpecID())
    handle.write("Image base: %s\n" % currentProgram.getImageBase())
    handle.write("Memory blocks: %d\n" % len(memory_rows))
    handle.write("Functions exported: %d\n" % len(function_rows))
    handle.write("Targets listed: %d\n" % len(target_rows))
    handle.write("Xrefs to target addresses: %d\n" % len(xref_rows))
    handle.write("\nThis export is evidence from the currently open program.\n")
    handle.write("It does not prove the loader map is correct; compare memory_blocks\n")
    handle.write("and target bytes against GH-001/GH-002 before interpreting xrefs.\n")
finally:
    handle.close()

print("GH-006 export complete: %s" % out_path)
print("Targets: %d | xrefs: %d | functions: %d" % (
    len(target_rows), len(xref_rows), len(function_rows)))
