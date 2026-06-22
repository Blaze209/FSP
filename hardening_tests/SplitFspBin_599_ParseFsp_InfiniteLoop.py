import sys
import os
import signal

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def handler(signum, frame):
    raise Exception("Infinite loop detected!")

def test_parsefsp_infiniteloop():
    print("Testing ParseFsp with zero-length FSP common header...")

    # Create a dummy FV with FSP header
    fv_data = bytearray(b'\xff' * 2048)
    fvh = SplitFspBin.EFI_FIRMWARE_VOLUME_HEADER.from_buffer(fv_data, 0)
    fvh.Signature = b'_FVH'
    fvh.HeaderLength = 0x48
    fvh.FvLength = 2048
    fvh.ExtHeaderOffset = 0

    # FFS at 0x48
    ffs_offset = 0x48
    ffsh = SplitFspBin.EFI_FFS_FILE_HEADER.from_buffer(fv_data, ffs_offset)
    ffsh.Type = SplitFspBin.EFI_FV_FILETYPE.RAW
    ffsh.Size.set_value(1024)

    # Section at ffs_offset + 0x18 = 0x60
    sec_offset = ffs_offset + 0x18
    sech = SplitFspBin.EFI_COMMON_SECTION_HEADER.from_buffer(fv_data, sec_offset)
    sech.Type = SplitFspBin.EFI_SECTION_TYPE.RAW
    sech.Size.set_value(512)

    # FSPH at sec_offset + 4 = 0x64
    fsp_offset = sec_offset + 4
    fih = SplitFspBin.FSP_INFORMATION_HEADER.from_buffer(fv_data, fsp_offset)
    fih.Signature = b'FSPH'
    fih.HeaderLength = 0x48
    fih.ImageSize = 2048

    # FSPP or other common header at fsp_offset + HeaderLength = 0xAC
    fch_offset = fsp_offset + fih.HeaderLength
    fch = SplitFspBin.FSP_COMMON_HEADER.from_buffer(fv_data, fch_offset)
    fch.Signature = b'XXXX'
    fch.HeaderLength = 0

    # Mock FirmwareDevice
    with open('dummy_fsp.fd', 'wb') as f:
        f.write(fv_data)

    fd = SplitFspBin.FirmwareDevice(0, 'dummy_fsp.fd')
    fd.ParseFd()

    signal.signal(signal.SIGALRM, handler)
    signal.alarm(2)

    try:
        fd.ParseFsp()
        print("Success: ParseFsp finished (loop was broken by validation).")
    except Exception as e:
        print(f"Failure: {e}")
    finally:
        signal.alarm(0)
        if os.path.exists('dummy_fsp.fd'):
            os.remove('dummy_fsp.fd')

if __name__ == "__main__":
    test_parsefsp_infiniteloop()
