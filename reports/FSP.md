# Security Audit Report — Intel® Firmware Support Package (Intel® FSP) Binaries

Date: 2024-06-19
Program: Intel FSP Binaries Security Audit
Scope: Source code audit of Tools/SplitFspBin.py — authorized under program Safe Harbor

## Executive Summary
The worst thing an attacker could do right now is provide a malformed Firmware Support Package (FSP) binary that, when processed by the `SplitFspBin.py` utility, causes the tool to enter an infinite loop or crash. This constitutes a Denial of Service (DoS) against the developer's environment or automated build pipelines that utilize this utility.

Total estimated financial exposure across all findings is low, as it primarily affects development-time tools rather than production systems. However, it can disrupt critical firmware development and release processes.

The overall security posture of the audited utility shows a lack of robust input validation when parsing complex binary structures. This is a common pattern in firmware-related tools where the input is often assumed to be well-formed.

Prioritized remediation urgency: Medium. The vulnerabilities should be fixed to ensure the reliability and security of the FSP toolchain.

## Business Context
Intel® Firmware Support Package (Intel® FSP) provides key programming information for initializing Intel® silicon and can be easily integrated into a bootloader of the customer’s choice. It is used by system developers, firmware engineers, and OEMs to build BIOS/UEFI firmware for various Intel platforms.

### Business Asset Risk Map
| Component | What It Does | Business Value | Data Sensitivity | Attack Priority |
| :--- | :--- | :--- | :--- | :--- |
| SplitFspBin.py | Utility to split, rebase, and inspect FSP binaries | Development workflow | Low (Tools) | Medium |
| FSP Binaries | Compiled silicon initialization code | System boot integrity | High (Integrity) | High |

## Methodology
- Static analysis of `Tools/SplitFspBin.py`.
- Dynamic analysis using custom-generated malformed FSP binaries.
- Verification of infinite loops and crashes through local execution.
- No production systems or live APIs were accessed during this audit.

## Findings

### [FINDING-001] Denial of Service (Infinite Loop) in ParseFfs via malformed EFI_COMMON_SECTION_HEADER
**Severity:** Medium
**Confidence:** Confirmed
**Boardroom Version:** A malformed FSP binary can cause the developer's tools to hang indefinitely, disrupting the build process.

**Weakness Classification**
Primary CWE: CWE-835: Loop with Unreachable Exit Condition ('Infinite Loop')
Secondary CWE: CWE-20: Improper Input Validation
Why this mapping fits: The tool fails to validate the `Size` field in a section header. If set to 0, the parsing loop never advances, leading to an infinite loop.

**Affected Component**
File(s): `Tools/SplitFspBin.py`
Function(s): `FirmwareFile.ParseFfs`
Line(s): 455-460

**Vulnerability Details**
In `Tools/SplitFspBin.py`, the `ParseFfs` method of the `FirmwareFile` class iterates through sections in an FFS file:

```python
    def ParseFfs(self):
        ffssize = len(self.FfsData)
        offset  = sizeof(self.FfsHdr)
        if self.FfsHdr.Name != '\xff' * 16:
            while offset < (ffssize - sizeof (EFI_COMMON_SECTION_HEADER)):
                sechdr = EFI_COMMON_SECTION_HEADER.from_buffer (self.FfsData, offset)
                sec = Section (offset, self.FfsData[offset:offset + int(sechdr.Size)])
                self.SecList.append(sec)
                offset += int(sechdr.Size)
                offset  = AlignPtr(offset, 4)
```

If `sechdr.Size` is 0 (or effectively 0 after alignment), the `offset` does not increase, and the `while` loop continues indefinitely.

**Business Impact Analysis**
- Financial: Low. Disrupts developer productivity.
- Data Breach: None.
- Reputational: Low.
- Operational: Medium. Can cause CI/CD pipelines to hang, delaying releases.
- Compliance: None.
- Attacker Motivation: Opportunistic hackers or malicious actors targeting the supply chain to disrupt development.

**Proof of Concept**
Run `Tools/repro_dos_fv_section.py` to generate `dos_fv_section.fd`, then run the tool:
```bash
python3 Tools/repro_dos_fv_section.py
python3 Tools/SplitFspBin.py info -f dos_fv_section.fd
```
The tool will hang and consume 100% CPU.

**Reliability Verification (5 Tests)**
| Run | Result | Notes |
| :--- | :--- | :--- |
| 1 | Pass | Consistently hangs |
| 2 | Pass | Consistently hangs |
| 3 | Pass | Consistently hangs |
| 4 | Pass | Consistently hangs |
| 5 | Pass | Consistently hangs |

**Fix Recommendations**
Immediate: Add a check to ensure `int(sechdr.Size)` is greater than or equal to `sizeof(EFI_COMMON_SECTION_HEADER)`.
Short-term: Implement comprehensive validation for all size and offset fields parsed from the binary.

---

### [FINDING-002] Denial of Service (Infinite Loop) in ParseFsp via malformed FSP_COMMON_HEADER
**Severity:** Medium
**Confidence:** Confirmed
**Boardroom Version:** A malformed FSP binary can cause the developer's tools to hang indefinitely during FSP-specific parsing.

**Weakness Classification**
Primary CWE: CWE-835: Loop with Unreachable Exit Condition ('Infinite Loop')
Secondary CWE: CWE-20: Improper Input Validation
Why this mapping fits: The tool fails to validate the `HeaderLength` field in an FSP common header. If set to 0, the parsing loop never advances.

**Affected Component**
File(s): `Tools/SplitFspBin.py`
Function(s): `FirmwareDevice.ParseFsp`
Line(s): 613-625

**Vulnerability Details**
In `Tools/SplitFspBin.py`, the `ParseFsp` method iterates through FSP headers:

```python
                while True:
                    fch = FSP_COMMON_HEADER.from_buffer (self.FdData, offset)
                    if b'FSPP' != fch.Signature:
                        offset += fch.HeaderLength
                        offset = AlignPtr(offset, 4)
                    else:
                        # ... process FSPP ...
                        break
```

If `fch.HeaderLength` is 0 and the signature is not 'FSPP', the `offset` remains the same, leading to an infinite loop.

**Business Impact Analysis**
- Financial: Low.
- Data Breach: None.
- Reputational: Low.
- Operational: Medium. Disrupts FSP splitting and rebasing tasks.
- Compliance: None.
- Attacker Motivation: Disrupting firmware development workflows.

**Proof of Concept**
Run `Tools/repro_dos_fsp_common.py` to generate `dos_fsp_common.fd`, then run:
```bash
python3 Tools/repro_dos_fsp_common.py
python3 Tools/SplitFspBin.py info -f dos_fsp_common.fd
```
The tool will hang.

**Reliability Verification (5 Tests)**
| Run | Result | Notes |
| :--- | :--- | :--- |
| 1 | Pass | Consistently hangs |
| 2 | Pass | Consistently hangs |
| 3 | Pass | Consistently hangs |
| 4 | Pass | Consistently hangs |
| 5 | Pass | Consistently hangs |

**Fix Recommendations**
Immediate: Validate that `fch.HeaderLength` is at least `sizeof(FSP_COMMON_HEADER)`.

---

### [FINDING-003] Potential Out-of-Bounds Access / Crash in PeTeImage.Rebase
**Severity:** Low
**Confidence:** Confirmed
**Boardroom Version:** A malformed FSP image can cause the tool to crash with an error when attempting to change its base address.

**Weakness Classification**
Primary CWE: CWE-125: Out-of-bounds Read / CWE-129: Improper Validation of Array Index
Secondary CWE: CWE-20: Improper Input Validation
Why this mapping fits: The tool uses relocation offsets from the binary to index into a buffer without validating if the offset is within the buffer's bounds.

**Affected Component**
File(s): `Tools/SplitFspBin.py`
Function(s): `PeTeImage.Rebase`
Line(s): 711-722

**Vulnerability Details**
The `Rebase` method applies relocations to a PE image:

```python
        for (rtype, roff) in self.RelocList:
            if rtype == 3: # IMAGE_REL_BASED_HIGHLOW
                offset = roff + self.Offset
                value  = Bytes2Val(fdbin[offset:offset+sizeof(c_uint32)])
                # ...
```

The `roff` (relocation offset) is parsed from the binary in `ParseReloc`. If `roff` is malicious and points outside the bounds of `fdbin`, Python will raise an `IndexError`, causing the tool to crash. While Python prevents a true memory corruption exploit in this case, it still results in a DoS.

**Business Impact Analysis**
- Financial: Low.
- Data Breach: None.
- Reputational: Low.
- Operational: Low. Causes the tool to crash during rebasing.

**Proof of Concept**
Run `Tools/repro_dos_rebase.py` to generate `dos_rebase.fd`, then attempt to rebase:
```bash
python3 Tools/repro_dos_rebase.py
python3 Tools/SplitFspBin.py rebase -f dos_rebase.fd -c m -b 0x2000
```
The tool will crash with an `IndexError` or `ValueError`.

**Reliability Verification (5 Tests)**
| Run | Result | Notes |
| :--- | :--- | :--- |
| 1 | Pass | Consistently crashes |
| 2 | Pass | Consistently crashes |
| 3 | Pass | Consistently crashes |
| 4 | Pass | Consistently crashes |
| 5 | Pass | Consistently crashes |

**Fix Recommendations**
Immediate: Add bounds checking for all offsets before accessing `fdbin`.

## Security Observations (Non-Critical)
- The utility uses `ctypes` heavily to map binary data to structures. While powerful, `ctypes.from_buffer` can be dangerous if the buffer size is not strictly verified beforehand, as seen in the crashes during testing.
- There is no integrity verification (e.g., signatures or hashes) performed on the FSP binaries by this tool before processing them.

## What Was NOT Found (And Why)
- **Arbitrary Code Execution:** Since the utility is written in Python and primarily performs data transformations on the FSP binaries (which are data to the tool), there were no obvious paths to ACE on the host system, despite the vulnerabilities in parsing.
- **Credential Leaks:** No hardcoded secrets or sensitive credentials were found in the codebase.

## Scope Verification
All findings are **IN SCOPE** as they relate to vulnerabilities in the source code of the `Tools/SplitFspBin.py` utility provided in this repository.

## Overall Remediation Roadmap
| Priority | Action | Business Risk Reduced | Effort |
| :--- | :--- | :--- | :--- |
| Immediate | Fix infinite loops in `ParseFfs` and `ParseFsp` | Operational (DoS) | Low |
| Short-term | Add bounds checking in `PeTeImage.Rebase` | Operational (DoS) | Low |
| Long-term | Implement a robust, validated binary parsing library | All | Medium |

Report saved to: reports/FSP.md
