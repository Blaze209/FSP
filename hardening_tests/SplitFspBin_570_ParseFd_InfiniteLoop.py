import sys
import os
import signal

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def handler(signum, frame):
    raise Exception("Infinite loop detected!")

def test_parsefd_infiniteloop():
    print("Testing ParseFd with zero-length FV...")

    # Create a dummy FD data with a FV header that has 0 length
    fd_data = bytearray(b'\x00' * 1024)
    fvh = SplitFspBin.EFI_FIRMWARE_VOLUME_HEADER.from_buffer(fd_data, 0)
    fvh.Signature = b'_FVH'
    fvh.FvLength = 0
    fvh.ExtHeaderOffset = 0

    # We need to mock a file for FirmwareDevice
    with open('dummy.fd', 'wb') as f:
        f.write(fd_data)

    fd = SplitFspBin.FirmwareDevice(0, 'dummy.fd')

    signal.signal(signal.SIGALRM, handler)
    signal.alarm(2)

    try:
        fd.ParseFd()
        print("Success: ParseFd finished (loop was broken by validation).")
    except Exception as e:
        print(f"Failure: {e}")
    finally:
        signal.alarm(0)
        if os.path.exists('dummy.fd'):
            os.remove('dummy.fd')

if __name__ == "__main__":
    test_parsefd_infiniteloop()
