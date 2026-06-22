import sys
import os
import signal

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def handler(signum, frame):
    raise Exception("Infinite loop detected!")

def test_parsefv_infiniteloop():
    print("Testing ParseFv with small non-zero FFS header...")

    # Create a dummy FV header
    fv_data = bytearray(b'\xff' * 2048)
    fvh = SplitFspBin.EFI_FIRMWARE_VOLUME_HEADER.from_buffer(fv_data)
    fvh.Signature = b'_FVH'
    fvh.HeaderLength = 0x48
    fvh.FvLength = 2048
    fvh.ExtHeaderOffset = 0

    # Place a malformed FFS header with Size = 1 (too small) at the start of FFS area
    offset = 0x48
    ffs_header = SplitFspBin.EFI_FFS_FILE_HEADER.from_buffer(fv_data, offset)
    ffs_header.Name = (SplitFspBin.c_uint8 * 16)(*([0] * 16))
    ffs_header.Size.set_value(1) # Too small

    fv = SplitFspBin.FirmwareVolume(0, fv_data)

    # Set a alarm to catch infinite loop
    signal.signal(signal.SIGALRM, handler)
    signal.alarm(2)

    try:
        fv.ParseFv()
        print("Success: ParseFv finished (loop/crash was broken by validation).")
    except Exception as e:
        print(f"Failure: {e}")
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    test_parsefv_infiniteloop()
