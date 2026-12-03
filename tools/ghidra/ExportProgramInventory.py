# ExportProgramInventory.py
#@category Asphalt3
# Export a compact inventory from the currently open Ghidra program.
# Run from Ghidra Script Manager. This script does not modify the program.

import csv

output_file = askFile("Choose inventory CSV output", "Save")
if output_file is None:
    printerr("No output file selected; export cancelled.")
    exit()

def csv_text(value):
    if value is None:
        return ""
    text_value = str(value)
    return text_value.replace("\r", " ").replace("\n", " ")

program_name = currentProgram.getName()
listing = currentProgram.getListing()
memory = currentProgram.getMemory()
function_manager = currentProgram.getFunctionManager()

handle = open(output_file.getAbsolutePath(), "w")
writer = csv.writer(handle)

writer.writerow(["record_type", "name", "start", "end", "read", "write", "execute", "details"])
writer.writerow(["program", csv_text(program_name), "", "", "", "", "", "Ghidra inventory export"])

# Memory blocks
for block in memory.getBlocks():
    writer.writerow([
        "memory_block",
        csv_text(block.getName()),
        str(block.getStart()),
        str(block.getEnd()),
        str(block.isRead()),
        str(block.isWrite()),
        str(block.isExecute()),
        "initialized=" + str(block.isInitialized())
    ])

# Functions
functions = function_manager.getFunctions(True)
for function in functions:
    writer.writerow([
        "function",
        csv_text(function.getName()),
        str(function.getEntryPoint()),
        "",
        "",
        "",
        "",
        "thunk=" + str(function.isThunk())
    ])

# Defined data and string-like values
data_iterator = listing.getDefinedData(True)
for data in data_iterator:
    try:
        value = data.getValue()
        if value is None:
            continue
        data_type_name = data.getDataType().getName()
        if "string" not in data_type_name.lower() and not isinstance(value, basestring):
            continue
        writer.writerow([
            "defined_data",
            csv_text(data_type_name),
            str(data.getAddress()),
            str(data.getMaxAddress()),
            "",
            "",
            "",
            csv_text(value)
        ])
    except:
        # Some defined data types do not expose a printable value.
        pass

handle.close()
println("Inventory exported to: " + output_file.getAbsolutePath())
