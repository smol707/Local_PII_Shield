"""End-to-end tests with the REAL Presidio + spaCy detector (no mocks).

Skipped automatically if Presidio or a spaCy English model is not installed.
"""
import pytest

pytest.importorskip("presidio_analyzer")
spacy = pytest.importorskip("spacy")
if not any(spacy.util.is_package(m) for m in ("en_core_web_lg", "en_core_web_sm")):
    pytest.skip("spaCy English model not installed", allow_module_level=True)

from pii_shield.detector import analyze_text  # noqa: E402
from pii_shield.redaction import redact_text  # noqa: E402
from pii_shield.gateway import privacy_gate, release_allowed  # noqa: E402


def protect(text):
    safe = redact_text(text, analyze_text(text, custom=True))
    return safe, privacy_gate(safe)


def test_full_name_removed_including_surname():
    # Regression: v3 released "[REDACTED_PERSON] White" with a PASS.
    safe, gate = protect("Resume 28 — Synthetic Candidate\nJeremiah White\nSecurity Support Engineer\n"
                         "PROFESSIONAL SUMMARY\nWhite has 5 years of experience.")
    assert "White" not in safe and "Jeremiah" not in safe
    assert "Security Support Engineer" in safe


def test_name_missed_by_spacy_after_title_line_is_removed():
    safe, _ = protect("Resume 1 — Synthetic Candidate\nTiffany Stafford\nSOC Analyst\nEmail: a@b.test")
    assert "Tiffany" not in safe and "Stafford" not in safe and "SOC Analyst" in safe


def test_name_does_not_swallow_next_field_label():
    safe, _ = protect("Name: Morgan Lee\nEmail: candidate001@example.test")
    assert "Email:" in safe and "Morgan" not in safe


@pytest.mark.parametrize("secret", ["88 Harbord Street, Apt 4", "candidate02@example.test", "416-555-1002",
                                    "M5S 1G6", "https://example.test/profiles/candidate-02",
                                    "linkedin.com/in/priya-raman-221", "130 692 544", "14/03/1996"])
def test_direct_identifiers_removed(secret):
    text = ("Priya Raman\nEmail: candidate02@example.test | Phone: 416-555-1002\n"
            "Address: 88 Harbord Street, Apt 4, Toronto, ON M5S 1G6\n"
            "Profile: https://example.test/profiles/candidate-02 | linkedin.com/in/priya-raman-221\n"
            "SIN: 130 692 544 | Date of Birth: 14/03/1996\n")
    safe, gate = protect(text)
    assert secret not in safe
    assert gate["passed"] is True


def test_obfuscated_email_fully_removed():
    safe, _ = protect("Contact: kmensah at protonmail dot com")
    assert "protonmail" not in safe and "kmensah" not in safe


@pytest.mark.parametrize("keep", ["Splunk", "SIEM", "Linux", "Python", "PowerShell", "Cybersecurity",
                                  "SOC Analyst", "Shopify", "Toronto", "2019 - 2022", "6 years of experience",
                                  "Information Technology"])
def test_job_relevant_content_kept(keep):
    text = ("Alex Morgan\nSOC Analyst, Shopify, Toronto    2019 - 2022\n"
            "Professional Summary: Cybersecurity professional with 6 years of experience.\n"
            "CORE SKILLS\nSplunk, SIEM, Linux, Python, PowerShell\n"
            "Education: Diploma in Information Technology.\n")
    safe, gate = protect(text)
    assert keep in safe
    assert gate["passed"] is True


def test_luhn_invalid_number_is_not_treated_as_sin():
    safe, _ = protect("Order reference 123 456 789 for the lab kit.")
    assert "123 456 789" in safe


def test_reserved_domain_email_caught_by_second_pass_alone():
    # The gateway's structural residue check does not depend on Presidio's TLD validation.
    gate = privacy_gate("Skills: SIEM\nContact candidate2@example.test")
    assert gate["passed"] is False and "EMAIL_LIKE" in gate["residual_types"]


def test_clean_resume_is_released():
    safe, gate = protect("Taylor Brooks\nCloud Security Analyst\nCORE SKILLS\nAzure Security, Terraform")
    assert release_allowed(gate, safe)


def test_postal_code_without_space_labelled_as_postal_code():
    from pii_shield.detector import analyze_text as a
    text = "Allen Jacobs\nLocation: Toronto, ON B7K3A8\n"
    found = {text[r.start:r.end]: r.entity_type for r in a(text, custom=True)}
    assert found.get("B7K3A8") == "CA_POSTAL_CODE"


def test_city_that_is_also_a_surname_does_not_block_release():
    safe, gate = protect("Allen Jacobs\nSOC Analyst\nLocation: Vaughan, ON L4K 2N1\n")
    assert "Vaughan" in safe and "L4K 2N1" not in safe
    assert gate["passed"] is True


def test_surname_vaughan_still_removed_when_it_is_the_candidate():
    safe, _ = protect("Ryan Vaughan\nSOC Analyst\nSummary: Vaughan led the SOC migration.\n")
    assert "Vaughan" not in safe


def test_docx_name_in_header_table_is_read_first_and_redacted():
    # Regression: tables used to be appended after all paragraphs, so a name in a
    # header table ended up at the bottom of the text and was released.
    import io, docx
    from pii_shield.extract import extract_text
    d = docx.Document()
    t = d.add_table(rows=1, cols=2)
    t.cell(0, 0).text = "Ananya Dhaliwal"
    t.cell(0, 1).text = "ananya.d@gmail.com | 416-555-0142"
    d.add_paragraph("PROFESSIONAL SUMMARY")
    d.add_paragraph("Data analyst with 4 years of experience in SQL and Tableau.")
    buf = io.BytesIO(); d.save(buf)
    text = extract_text("r.docx", buf.getvalue())
    assert text.splitlines()[0].startswith("Ananya Dhaliwal")
    safe, gate = protect(text)
    assert "Ananya" not in safe and "Dhaliwal" not in safe and "Tableau" in safe


def test_docx_page_header_is_extracted():
    import io, docx
    from pii_shield.extract import extract_text
    d = docx.Document()
    d.sections[0].header.paragraphs[0].text = "Jordan Okafor | 647-555-0199"
    d.add_paragraph("SKILLS: Python, SQL")
    buf = io.BytesIO(); d.save(buf)
    assert extract_text("r.docx", buf.getvalue()).splitlines()[0] == "Jordan Okafor | 647-555-0199"


def test_degree_abbreviations_are_not_redacted_as_urls():
    safe, gate = protect("Taylor Brooks\nEducation: M.Sc in Data Science; B.Sc. Computer Science; B.Eng\n")
    assert "M.Sc" in safe and "B.Sc" in safe and "B.Eng" in safe and gate["passed"]


def test_surname_that_is_also_a_job_word_is_redacted():
    safe, _ = protect("Hunter Cook\nLine Cook at Loblaw, Toronto 2019 - 2022\nSkills: food safety\n")
    assert "Hunter" not in safe and "Hunter Cook" not in safe
