"""Protected-resume export (TXT, DOCX, PDF).

Exports get generic names (protected_resume_01.pdf) because original file names often contain
the candidate's name ("Jane_Doe_Resume.pdf"), and document metadata (author, title) is blanked.
Callers must only export resumes that passed the gateway (see gateway.release_allowed).
"""
import io
from xml.sax.saxutils import escape


def protected_filename(index: int, ext: str) -> str:
    return f"protected_resume_{index:02d}{ext}"


def make_export(text: str, fmt: str):
    """Return (bytes, mime type, extension) for a sanitized resume."""
    if fmt == "TXT":
        return text.encode("utf-8"), "text/plain", ".txt"
    if fmt == "DOCX":
        from docx import Document
        doc = Document()
        cp = doc.core_properties
        cp.author = cp.last_modified_by = cp.title = cp.subject = cp.keywords = cp.comments = ""
        doc.add_heading("Privacy-Screened Resume", 0)
        doc.add_paragraph("PII values have been replaced with typed placeholders.")
        for para in text.splitlines():
            doc.add_paragraph(para)
        out = io.BytesIO()
        doc.save(out)
        return out.getvalue(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"
    if fmt == "PDF":
        from reportlab.lib.pagesizes import LETTER
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
        out = io.BytesIO()
        pdf = SimpleDocTemplate(out, pagesize=LETTER, rightMargin=48, leftMargin=48, topMargin=48,
                                bottomMargin=48, title="Privacy-Screened Resume", author="", subject="")
        styles = getSampleStyleSheet()
        story = [Paragraph("Privacy-Screened Resume", styles["Title"]), Spacer(1, 12),
                 Paragraph("PII values have been replaced with typed placeholders.", styles["Italic"]), Spacer(1, 12)]
        for para in text.splitlines():
            story.extend([Paragraph(escape(para) if para.strip() else "&nbsp;", styles["BodyText"]), Spacer(1, 5)])
        pdf.build(story)
        return out.getvalue(), "application/pdf", ".pdf"
    raise ValueError("Unknown export format")
