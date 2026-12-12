from src.pii_shield.extract import extract_text, validate_extracted_text

def test_txt_extraction():
    assert "hello" in extract_text("a.txt", b"hello")

def test_empty_text_rejected():
    try:
        validate_extracted_text("   ")
        assert False
    except ValueError:
        assert True
