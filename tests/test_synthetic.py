from pathlib import Path
from pii_shield.synthetic import generate_demo_resumes, generate_corpus


def test_demo_resumes_have_30_unique_profiles_in_random_single_formats(tmp_path):
    items = generate_demo_resumes(count=30, output_dir=tmp_path / "demo")
    assert len(items) == 30
    assert [item["label"] for item in items] == [f"Resume {i}" for i in range(1, 31)]
    assert all(len(item["formats"]) == 1 and item["formats"][0] in {"TXT", "DOCX", "PDF"} for item in items)
    assert len({item["text"] for item in items}) == 30
    assert len({item["name"] for item in items}) == 30
    assert len({item["role"] for item in items}) == 30
    assert len({item["education"] for item in items}) == 30
    assert len({item["employer"] for item in items}) == 30
    assert len({item["certification"] for item in items}) == 30
    assert len({item["achievement"] for item in items}) == 30
    for item in items:
        assert len(item["files"]) == 1
        for fmt, path in item["files"].items():
            p = Path(path)
            assert p.is_file() and p.stat().st_size > 300
            assert p.suffix.lower() == {"TXT": ".txt", "DOCX": ".docx", "PDF": ".pdf"}[fmt]


def test_evaluation_corpus_remains_separate_txt_only_set(tmp_path):
    records = generate_corpus(count=4, output_dir=tmp_path / "corpus")
    output = tmp_path / "corpus"
    assert len(records) == 4
    assert len(list(output.glob("synthetic_resume_*.txt"))) == 4
    assert not list(output.glob("synthetic_resume_*.docx"))
    assert not list(output.glob("synthetic_resume_*.pdf"))
    assert (output / "labels.json").is_file()


def test_labelled_corpus_is_identical_even_after_demo_generation(tmp_path):
    """Regression: generating demo resumes first used to change the labelled corpus,
    so the A/B/C numbers moved between runs."""
    import hashlib
    from pii_shield.synthetic import generate_corpus, generate_demo_resumes
    generate_corpus(30, output_dir=tmp_path / "a")
    generate_demo_resumes(30, output_dir=tmp_path / "demo")
    generate_corpus(30, output_dir=tmp_path / "b")
    digest = lambda p: hashlib.md5((p / "labels.json").read_bytes()).hexdigest()
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
