import sys
import os
import struct

# Add Tools to path
sys.path.append(os.path.join(os.getcwd(), 'Tools'))

from SplitFspBin import PeTeImage

def test_misaligned_rebase():
    print("Testing rebase with misaligned delta...")

    data = bytearray(b'\x00' * 0x1000)
    data[0:2] = b'MZ'
    data[0x3C:0x3E] = struct.pack('<H', 0x40)
    data[0x40:0x44] = b'PE\x00\x00'
    data[0x40+4+16:0x40+4+18] = struct.pack('<H', 224)
    opt_offset = 0x40 + 4 + 20
    data[opt_offset:opt_offset+2] = struct.pack('<H', 0x10B) # PE32
    data[opt_offset+92:opt_offset+96] = struct.pack('<I', 16) # NumberOfRvaAndSizes

    reloc_dir_offset = opt_offset + 96 + (5 * 8)
    data[reloc_dir_offset:reloc_dir_offset+4] = struct.pack('<I', 0x200)
    data[reloc_dir_offset+4:reloc_dir_offset+8] = struct.pack('<I', 12)

    data[0x200:0x204] = struct.pack('<I', 0x100) # PageRVA
    data[0x204:0x208] = struct.pack('<I', 12) # BlockSize
    data[0x208:0x20A] = struct.pack('<H', (3 << 12) | 0)

    data[0x100:0x104] = struct.pack('<I', 0x1000)

    img = PeTeImage(0, data)
    img.ParseReloc()

    delta = 1
    new_data = bytearray(data)
    img.Rebase(delta, new_data)

    result = struct.unpack('<I', new_data[0x100:0x104])[0]
    print(f"Original: 0x1000, Delta: 1, Result: {hex(result)}")

    if result % 4 != 0:
        print("Test passed: Rebase produced misaligned address")

if __name__ == "__main__":
    test_misaligned_rebase()
