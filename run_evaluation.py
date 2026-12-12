import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "src"))
from pii_shield.evaluate import evaluate
if __name__ == "__main__":
    for result in evaluate():
        print(result)
