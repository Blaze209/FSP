import sys
import os

# Add the Tools directory to sys.path
sys.path.append(os.path.join(os.path.dirname(__file__), '../Tools'))
import SplitFspBin

def test_bytes2val_empty():
    print("Testing Bytes2Val with empty input...")
    # After fix, Bytes2Val(b'') returns 0 instead of raising TypeError
    val = SplitFspBin.Bytes2Val(b'')
    if val == 0:
        print("Success: Bytes2Val(b'') returned 0 as expected.")
    else:
        print(f"Error: Bytes2Val(b'') returned {val}, expected 0.")

if __name__ == "__main__":
    test_bytes2val_empty()
