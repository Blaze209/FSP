import sys
import os
import struct

# Add Tools to path
sys.path.append(os.path.join(os.getcwd(), 'Tools'))

from SplitFspBin import PeTeImage

def test_parse_reloc_crash():
    print("Testing crash in PeTeImage.ParseReloc...")

    data = bytearray(b'\x00' * 0x1000)
    data[0:2] = b'MZ'
    data[0x3C:0x3E] = struct.pack('<H', 0x40)
    data[0x40:0x44] = b'PE\x00\x00'
    data[0x40+4+16:0x40+4+18] = struct.pack('<H', 224)

    opt_offset = 0x40 + 4 + 20
    data[opt_offset:opt_offset+2] = struct.pack('<H', 0x10B) # PE32
    data[opt_offset+92:opt_offset+96] = struct.pack('<I', 16) # NumberOfRvaAndSizes

    reloc_dir_offset = opt_offset + 96 + (5 * 8)
    data[reloc_dir_offset:reloc_dir_offset+4] = struct.pack('<I', 0x200) # VirtualAddress
    data[reloc_dir_offset+4:reloc_dir_offset+8] = struct.pack('<I', 0x100) # Size

    # Block Header at 0x200
    # If BlockSize is 0, rlen is 0 - 8 = -8.
    data[0x200:0x204] = struct.pack('<I', 0x1000) # PageRVA
    data[0x204:0x208] = struct.pack('<I', 0)

    img = PeTeImage(0, data)
    try:
        img.ParseReloc()
    except ValueError as e:
        print(f"Test passed: Caught expected crash: {e}")
    except Exception as e:
        print(f"Test failed: Caught unexpected exception: {e}")

if __name__ == "__main__":
    test_parse_reloc_crash()
