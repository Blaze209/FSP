import sys
import os
import struct

# Add Tools to path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_oob_rebase_corruption():
    """
    Scenario: Relocation offset points outside the buffer.
    Expected: Rebase should validate offsets before patching.
    Actual: bytearray slice assignment beyond length appends data, causing silent buffer corruption.
    """
    print("Running: test_oob_rebase_corruption")

    # Minimal PE32 with relocation pointing to RVA 0x1110
    data = bytearray(b'\x00' * 1000)
    data[0:2] = b'MZ'
    data[0x3C:0x3E] = struct.pack('<H', 0x40) # e_lfanew
    data[0x40:0x44] = b'PE\x00\x00' # Signature
    data[0x44:0x46] = struct.pack('<H', 0x14C) # Machine (x86)
    data[0x54:0x56] = struct.pack('<H', 224) # SizeOfOptionalHeader = 0xE0

    opt_offset = 0x40 + 24
    data[opt_offset : opt_offset+2] = struct.pack('<H', 0x10B) # Magic (PE32)
    data[opt_offset + 28 : opt_offset + 32] = struct.pack('<I', 0x1000) # ImageBase
    data[opt_offset + 92 : opt_offset + 96] = struct.pack('<I', 16) # NumberOfRvaAndSizes

    reloc_dir_offset = opt_offset + 96 + (5 * 8)
    data[reloc_dir_offset : reloc_dir_offset+4] = struct.pack('<I', 0x200) # VirtualAddress
    data[reloc_dir_offset + 4 : reloc_dir_offset + 8] = struct.pack('<I', 12) # Size

    data[0x200 : 0x204] = struct.pack('<I', 0x1000) # PageRVA
    data[0x204 : 0x208] = struct.pack('<I', 12) # BlockSize
    data[0x208 : 0x20A] = struct.pack('<H', (3 << 12) | 0x110) # Type HIGHLOW, Offset 0x110

    img = SplitFspBin.PeTeImage(0, data)
    img.ParseReloc()

    original_len = len(data)
    try:
        # Rebase delta = 0x1000.
        # offset = 0 + 0x1000 + 0x110 = 0x1110.
        # This is beyond original_len (1000).

        # In current SplitFspBin.py, this will fail with TypeError in Bytes2Val
        # if the slice is empty, BUT it would append if it were a valid length slice.
        # Actually: fdbin[offset:offset+4] = Val2Bytes(value, 4)
        # If offset is 1110, it appends 110 zero bytes + 4 bytes.

        img.Rebase(0x1000, data)
    except TypeError:
        # This is what currently happens: Bytes2Val(fdbin[1110:1114]) -> Bytes2Val([]) -> reduce fails.
        print("Caught expected TypeError in Bytes2Val (indicates OOB access)")
        return
    except Exception as e:
        print(f"Caught exception: {type(e).__name__}: {e}")
        return

    if len(data) > original_len:
        print(f"FAILURE: Buffer grew from {original_len} to {len(data)} (Silent Corruption)")
        sys.exit(1)

if __name__ == '__main__':
    test_oob_rebase_corruption()
