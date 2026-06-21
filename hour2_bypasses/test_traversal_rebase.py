import sys
import os
import struct

# Add Tools to path
sys.path.append(os.path.join(os.getcwd(), 'Tools'))

from SplitFspBin import RebaseFspBin

def test_directory_traversal():
    print("Testing directory traversal via OutputDir...")

    orig_fsp = "WhitleyFspBinPkg/Fsp.fd"
    if not os.path.exists(orig_fsp):
        print(f"Skipping test: {orig_fsp} not found")
        return

    malicious_dir = "traversal_test_dir"
    os.makedirs(malicious_dir, exist_ok=True)

    sibling_dir = "sibling_dir"
    os.makedirs(sibling_dir, exist_ok=True)

    try:
        RebaseFspBin(orig_fsp, ['t'], ['0xFFF22000'], os.path.join(malicious_dir, "..", sibling_dir), "escaped.fd")
        if os.path.exists(os.path.join(sibling_dir, "escaped.fd")):
            print("Test passed: Directory traversal successful")
        else:
            print("Test failed: File not found in sibling directory")
    except Exception as e:
        print(f"Test errored: {e}")
    finally:
        # Cleanup
        if os.path.exists(os.path.join(sibling_dir, "escaped.fd")):
             os.remove(os.path.join(sibling_dir, "escaped.fd"))
        if os.path.exists(malicious_dir): os.rmdir(malicious_dir)
        if os.path.exists(sibling_dir): os.rmdir(sibling_dir)

if __name__ == "__main__":
    test_directory_traversal()
