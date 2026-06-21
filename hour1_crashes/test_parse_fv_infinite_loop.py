import sys
import os
import struct
import signal

# Add Tools to path
sys.path.append(os.path.join(os.getcwd(), 'Tools'))

from SplitFspBin import FirmwareVolume

def test_infinite_loop():
    print("Testing infinite loop in FirmwareVolume.ParseFv (child FV search)...")

    fv_length = 0x2000
    data = bytearray(b'\x00' * fv_length)

    # EFI_FIRMWARE_VOLUME_HEADER
    data[32:40] = struct.pack('<Q', fv_length) # FvLength
    data[40:44] = b'_FVH'
    data[48:50] = struct.pack('<H', 56) # HeaderLength

    # FFS Header at 56
    offset = 56
    data[offset:offset+16] = b'A' * 16 # Name
    data[offset+18] = 0x0B # Type = FIRMWARE_VOLUME_IMAGE
    data[offset+20:offset+23] = struct.pack('<I', 100)[0:3] # Size = 100

    # Section Header at 56 + 24 = 80
    sec_offset = 80
    data[sec_offset+3] = 0x01 # Type = COMPRESSION (anything but 0x17)
    data[sec_offset:sec_offset+3] = b'\x00\x00\x00' # Size = 0

    fv = FirmwareVolume(0, data)

    def handler(signum, frame):
        raise TimeoutError("Infinite Loop Detected!")

    signal.signal(signal.SIGALRM, handler)
    signal.alarm(2)

    try:
        fv.ParseFv()
        signal.alarm(0)
        print("Test failed: No infinite loop detected")
    except TimeoutError:
        print("Test passed: Infinite loop detected")
    except Exception as e:
        print(f"Test errored: {e}")

if __name__ == "__main__":
    test_infinite_loop()
