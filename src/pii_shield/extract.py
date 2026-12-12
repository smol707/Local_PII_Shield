from pathlib import Path
from io import BytesIO
from docx import Document
from pypdf import PdfReader

MAX_FILE_BYTES = 10 * 1024 * 1024

def extract_text(filename: str, content: bytes) -> str:
    """Extract text locally from TXT, selectable-text PDF, or DOCX."""
    if len(content) > MAX_FILE_BYTES:
        raise ValueError("File exceeds the 10 MB prototype limit.")
    suffix = Path(filename).suffix.lower()
    if suffix == ".txt":
        for encoding in ("utf-8-sig", "utf-8", "cp1252"):
            try:
                return content.decode(encoding)
            except UnicodeDecodeError:
                continue
        raise ValueError("Could not decode this TXT file.")
    if suffix == ".pdf":
        reader = PdfReader(BytesIO(content))
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs are not supported.")
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    if suffix == ".docx":
        return _docx_text(Document(BytesIO(content)))
    raise ValueError("Unsupported file type. Upload TXT, PDF, or DOCX.")

def _block_text(container) -> list[str]:
    """Paragraphs and tables in the order they appear (python-docx lists tables separately)."""
    from docx.table import Table
    from docx.text.paragraph import Paragraph
    lines = []
    for child in container._element.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            text = Paragraph(child, container).text
            if text.strip():
                lines.append(text)
        elif tag == "tbl":
            for row in Table(child, container).rows:
                cells = []
                for cell in row.cells:
                    value = "\n".join(_block_text(cell)).strip()
                    if value and value not in cells:   # merged cells repeat their text
                        cells.append(value)
                if cells:
                    lines.append(" | ".join(cells))
    return lines


def _docx_text(doc) -> str:
    """Page headers first, then the body in document order, then footers.

    Resumes often put the candidate's name in a page header or a header table; reading
    tables after all paragraphs moved the name away from the top of the text, where the
    header-name rule and the NER model find it most reliably.
    """
    lines, seen = [], set()
    def add(block):
        for line in block:
            if line not in seen:
                seen.add(line); lines.append(line)
    for section in doc.sections:
        add(_block_text(section.header))
    add(_block_text(doc._body))
    for section in doc.sections:
        add(_block_text(section.footer))
    return "\n".join(lines)


def validate_extracted_text(text: str) -> str:
    if not text or not text.strip():
        raise ValueError("No readable text was extracted. Scanned PDFs need OCR, which is outside this prototype.")
    if len(text) > 200_000:
        raise ValueError("Extracted text exceeds the 200,000-character prototype limit.")
    return text
