import sys
import os

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_patch_oob():
    print("Testing FspImage.Patch with out-of-bounds offset...")

    # Mock Fih
    class MockFih:
        def __init__(self):
            self.ImageSize = 300
            self.ComponentAttribute = 0

    fih = MockFih()
    patch_list = [0x00000050] # Offset 0x50 = 80

    fsp = SplitFspBin.FspImage(0, fih, 0, patch_list)

    fdbin = bytearray(b'\x00' * 82)
    original_len = len(fdbin)

    try:
        fsp.Patch(0x10, fdbin)
        if len(fdbin) == original_len:
            print("Success: fdbin size remained unchanged (OOB patch was skipped).")
        else:
            print(f"Error: fdbin size increased to {len(fdbin)}. Silent data corruption still occurs.")
    except Exception as e:
        print(f"Failure: {e}")

if __name__ == "__main__":
    test_patch_oob()
