import sys
import os
import signal
from ctypes import *

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def handler(signum, frame):
    raise Exception("Infinite loop detected!")

def test_parsereloc_infiniteloop():
    print("Testing ParseReloc with malformed relocation block...")

    # Create a dummy PE image with a relocation section
    data = bytearray(b'\x00' * 1024)
    dos_header = SplitFspBin.EFI_IMAGE_DOS_HEADER.from_buffer(data)
    dos_header.e_magic = 0x5A4D
    dos_header.e_lfanew = 0x40

    pe_header = SplitFspBin.EFI_IMAGE_NT_HEADERS32.from_buffer(data, 0x40)
    pe_header.Signature = 0x4550
    pe_header.OptionalHeader.PeOptHdr.Magic = 0x10b # PE32
    pe_header.FileHeader.SizeOfOptionalHeader = sizeof(SplitFspBin.EFI_IMAGE_OPTIONAL_HEADER32)
    pe_header.OptionalHeader.PeOptHdr.NumberOfRvaAndSizes = 6

    # Set up Relocation Directory
    reloc_dir = pe_header.OptionalHeader.PeOptHdr.DataDirectory[SplitFspBin.EFI_IMAGE_DIRECTORY_ENTRY.BASERELOC]
    reloc_dir.VirtualAddress = 0x200
    reloc_dir.Size = 100

    # Place a malformed relocation block with BlockSize = 4 (too small) at 0x200
    blkhdr = SplitFspBin.PE_RELOC_BLOCK_HEADER.from_buffer(data, 0x200)
    blkhdr.PageRVA = 0x1000
    blkhdr.BlockSize = 4

    img = SplitFspBin.PeTeImage(0, data)

    # Set a alarm to catch infinite loop
    signal.signal(signal.SIGALRM, handler)
    signal.alarm(2)

    try:
        img.ParseReloc()
        print("Success: ParseReloc finished (loop/crash was broken by validation).")
    except Exception as e:
        print(f"Failure: {e}")
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    test_parsereloc_infiniteloop()
