import sys
import os
import struct
from ctypes import *

# Add Tools to path to import SplitFspBin
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_infinite_loop_parse_fd():
    """
    Scenario: FvLength is 0 in a Firmware Volume Header within a Firmware Device.
    Expected: The parser should detect an invalid FvLength and raise an error or stop.
    Actual: The parser enters an infinite loop (if not for a subsequent crash in FirmwareVolume initialization).
    """
    print("Running: test_infinite_loop_parse_fd")

    # Create a dummy FV header with FvLength = 0
    fv_header = bytearray(b'\xff' * 16) # ZeroVector
    fv_header += b'\x00' * 16 # FileSystemGuid
    fv_header += struct.pack('<Q', 0) # FvLength = 0
    fv_header += b'_FVH' # Signature
    fv_header += struct.pack('<I', 0) # Attributes
    fv_header += struct.pack('<H', 48) # HeaderLength
    fv_header += struct.pack('<H', 0) # Checksum
    fv_header += struct.pack('<H', 0) # ExtHeaderOffset
    fv_header += b'\x00' # Reserved
    fv_header += b'\x02' # Revision

    fd_path = 'test_loop_fd.fd'
    with open(fd_path, 'wb') as f:
        f.write(fv_header + b'\x00' * 100)

    try:
        fd = SplitFspBin.FirmwareDevice(0, fd_path)
        # This currently crashes with ValueError because FvLength=0 leads to an empty slice,
        # and FirmwareVolume tries to parse EFI_FIRMWARE_VOLUME_HEADER from it.
        try:
            fd.ParseFd()
        except ValueError as e:
            print(f"Caught expected crash (ValueError): {e}")
            return
        except Exception as e:
            print(f"Caught exception: {e}")
            return

        # If it doesn't crash and doesn't loop, it's already fixed?
        # But we want to prove it's vulnerable to infinite loops if we don't crash.

    finally:
        if os.path.exists(fd_path): os.remove(fd_path)

if __name__ == '__main__':
    test_infinite_loop_parse_fd()
