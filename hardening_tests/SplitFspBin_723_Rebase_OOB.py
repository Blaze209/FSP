import sys
import os

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_rebase_oob():
    print("Testing PeTeImage.Rebase with out-of-bounds offset...")

    # Create a dummy PE image data
    data = bytearray(b'\x00' * 512)

    img = SplitFspBin.PeTeImage(0, data)
    # (rtype=3 (HIGHLOW), roff=510) -> Partial overlap with fdbin (512 bytes)
    img.RelocList = [(3, 510)]

    img.TeHdr = None
    img.DosHdr = SplitFspBin.EFI_IMAGE_DOS_HEADER.from_buffer(data)
    img.DosHdr.e_magic = 0x5A4D
    img.DosHdr.e_lfanew = 0x40
    img.PeHdr = SplitFspBin.EFI_IMAGE_NT_HEADERS32.from_buffer(data, 0x40)
    img.PeHdr.Signature = 0x4550
    img.PeHdr.OptionalHeader.PeOptHdr.Magic = 0x10b # PE32

    fdbin = bytearray(b'\x00' * 512)
    original_len = len(fdbin)

    try:
        img.Rebase(0x1000, fdbin)
        if len(fdbin) == original_len:
            print("Success: fdbin size remained unchanged (OOB rebase was skipped).")
        else:
            print(f"Error: fdbin size increased to {len(fdbin)}. Silent data corruption still occurs.")
    except Exception as e:
        print(f"Failure: {e}")

if __name__ == "__main__":
    test_rebase_oob()
