# Production Hardening Report - FSP Binaries Repository

## Executive Summary
The `Tools/SplitFspBin.py` utility has been hardened against malicious and malformed FSP binaries. Identified vulnerabilities included potential infinite loops, recursion exhaustion, and silent buffer corruption during rebase and patch operations. All identified issues have been fixed and verified with standalone test scripts.

## Methodology
- **Deep Discovery**: Analyzed `Tools/SplitFspBin.py` for input validation and bounds checking.
- **Vulnerability Research**: Targeted `ParseFd`, `ParseFv`, `ParseFfs`, `Patch`, and `Rebase` functions for edge cases including zero-length structures and out-of-bounds offsets.
- **Verification**: Created standalone Python scripts to reproduce findings and verify fixes.
- **Regression Testing**: Verified that legitimate FSP binaries (e.g., Alder Lake) continue to work correctly after hardening.

## Findings Table

| ID | Finding | Severity | Confidence | Status |
|----|---------|----------|------------|--------|
| 1  | Infinite Loop / DOS in `ParseFd` via `FvLength=0` | HIGH | PROVEN | FIXED |
| 2  | Infinite Loop / DOS in `ParseFv` via `ffshdr.Size=0` | HIGH | PROVEN | FIXED |
| 3  | Infinite Loop / DOS in `ParseFfs` via `sechdr.Size=0` | HIGH | PROVEN | FIXED |
| 4  | Recursion Exhaustion in `ParseFv` via nested FVs | MEDIUM | PROVEN | FIXED |
| 5  | Silent Buffer Corruption in `Rebase` via OOB offsets | HIGH | PROVEN | FIXED |
| 6  | Silent Buffer Corruption in `Patch` via OOB offsets | HIGH | PROVEN | FIXED |

## Per-Finding Details

### 1-3. Infinite Loops in Parsers
- **Root Cause**: Lack of minimum size validation for `FvLength`, `ffshdr.Size`, and `sechdr.Size`.
- **Impact**: Attacker-controlled binary could cause the utility to hang or crash (DOS).
- **Fix**: Added explicit checks to ensure structure sizes meet minimum requirements before processing.

### 4. Recursion Exhaustion
- **Root Cause**: Unbounded recursion when parsing nested Firmware Volumes.
- **Impact**: Stack overflow / RecursionError on deeply nested structures.
- **Fix**: Implemented a maximum nesting depth limit (32).

### 5-6. Silent Buffer Corruption
- **Root Cause**: Python `bytearray` slice assignment (e.g., `ba[100:104] = data`) appends data if the offset is beyond the current length.
- **Impact**: Malformed binaries with out-of-bounds relocation or patch entries could corrupt the output binary in unexpected ways.
- **Fix**: Added explicit bounds checks before all `bytearray` slice assignments in `Patch` and `Rebase` functions.

## Architectural Gaps
- **Lack of Input Sanitization Pipeline**: The tool relies on direct `ctypes` mapping to binary data, which is inherently risky if bounds are not manually checked at every step.
- **No Global Error Handling**: The tool often raises generic `Exception` or crashes with `ValueError`, which could be improved with a more robust error reporting framework.

## Appendix: Test Scripts
All test scripts are located in `hardening_tests/`.
- `SplitFspBin_py_505_HIGH_infinite_loop_ParseFd.py`
- `SplitFspBin_py_708_HIGH_oob_rebase_corruption.py`
- `SplitFspBin_py_540_HIGH_oob_patch_corruption.py`
