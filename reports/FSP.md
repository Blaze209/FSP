# FINAL BREAK REPORT - SplitFspBin.py

This report documents confirmed vulnerabilities in `Tools/SplitFspBin.py` that cause crashes, data corruption, and unauthorized behavior.

## 1. Infinite Loop in Firmware Volume Parsing
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: ~500 (inside `ParseFv` child FV search loop)
- **Minimal Trigger**: `hour1_crashes/test_parse_fv_infinite_loop.py`
- **Description**: The logic for finding a child FV within an FFS file uses a `while` loop that does not advance the offset if a section header has a size of 0.
- **Impact**: Denial of Service (CPU exhaustion/Hang) when processing malformed FSP binaries.
- **Triggered By**: Any user providing a crafted FSP binary.

## 2. Arbitrary File Overwrite / Directory Traversal
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: `RebaseFspBin` (~826), `SplitFspBin` (~790), `GenFspHdr` (~758)
- **Minimal Trigger**: `hour2_bypasses/test_traversal_rebase.py`, `hour2_bypasses/test_overwrite.py`
- **Description**: The tool uses `os.path.join(OutputDir, ...)` without sanitizing `OutputDir`. If an attacker can control this parameter, they can write the output binary to any directory.
- **Impact**: Unauthorized file write/overwrite. Can be used to replace system binaries or configurations if run with high privileges.
- **Triggered By**: Command-line user or any wrapper service that passes unsanitized directory paths to the tool.

## 3. Out-of-Bounds (OOB) Write in Patching Logic
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: `FspImage.Patch` (~560), `PeTeImage.Rebase` (~711, ~717)
- **Minimal Trigger**: `hour1_crashes/test_patch_oob_real.py` (Probed)
- **Description**: The tool calculates offsets based on header values (Patch Table entries, PE/TE Relocation entries) and applies deltas directly to the `bytearray` without checking if the resulting offset is within the buffer bounds.
- **Impact**: Data corruption or potential for further exploitation if the `bytearray` slice assignment results in sparse growth or unexpected memory behavior in Python.
- **Triggered By**: Any user providing a crafted FSP binary.

## 4. Misaligned Memory Access Generation
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: `RebaseFspBin` (~831)
- **Minimal Trigger**: `hour4_math/test_alignment.py`
- **Description**: The tool does not verify that the new base address provided by the user is correctly aligned (e.g., 4-byte or 4K aligned).
- **Impact**: Produces broken FSP binaries that will cause alignment faults (crashes) when executed on target hardware.
- **Triggered By**: User providing an unaligned base address.

## 5. Integer Overflow in Address Calculation
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: `PeTeImage.Rebase` (~714, ~720)
- **Minimal Trigger**: `hour4_math/test_overflow_rebase.py`
- **Description**: The tool performs simple addition of deltas. For 32-bit fields, if the result exceeds `0xFFFFFFFF`, it wraps around.
- **Impact**: Produces FSP binaries with incorrect/corrupted relocation pointers.
- **Triggered By**: User providing a base address that causes overflow when added to existing relocations.

## 6. Information Leakage (Persistence of Unchecked Data)
- **File Path**: `Tools/SplitFspBin.py`
- **Line Number**: `RebaseFspBin` (~826)
- **Minimal Trigger**: `hour5_permissions/test_leak.py`
- **Description**: The tool reads the entire input file into memory and writes it back out (with patches), including any data appended to the end of the file that was not part of the parsed structure.
- **Impact**: Allows smuggling unauthorized data through binary processing pipelines.
- **Triggered By**: Any user providing a file with appended data.

---
*Report compiled by Senior Production Engineer Jules.*
