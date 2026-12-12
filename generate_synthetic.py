import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "src"))
from pii_shield.synthetic import generate_corpus
if __name__ == "__main__":
    records = generate_corpus(count=30)
    print(f"Created {len(records)} synthetic resumes.")
