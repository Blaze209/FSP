import sys
import os
import struct

# Add Tools to path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_oob_patch_corruption():
    """
    Scenario: Patch offset points outside the buffer.
    Expected: Patch should validate offsets before patching.
    Actual: reduce() of empty iterable TypeError if slice is empty, or silent append if beyond bounds.
    """
    print("Running: test_oob_patch_corruption")

    fih = SplitFspBin.FSP_INFORMATION_HEADER()
    fih.ImageSize = 2000 # Larger than buffer

    # Patch offset 1500
    fsp = SplitFspBin.FspImage(0, fih, 0, [1500])

    data = bytearray(b'\x00' * 1000)

    try:
        fsp.Patch(0x1000, data)
    except TypeError:
        print("Caught expected TypeError in Bytes2Val (indicates OOB access)")
        return
    except Exception as e:
        print(f"Caught exception: {type(e).__name__}: {e}")
        return

    if len(data) > 1000:
        print(f"FAILURE: Buffer grew from 1000 to {len(data)} (Silent Corruption)")
        sys.exit(1)

if __name__ == '__main__':
    test_oob_patch_corruption()
