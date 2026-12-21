"""Low-risk PDF input policy (not a substitute for sandboxed processing)."""
from io import BytesIO
from pypdf import PdfReader

def check_pdf(pdf):
    reader = PdfReader(BytesIO(pdf), strict=True)
    if reader.is_encrypted:
        raise ValueError("Encrypted PDFs are not accepted.")
    if not 1 <= len(reader.pages) <= 200:
        raise ValueError("PDF must contain between 1 and 200 pages.")
    root = reader.trailer["/Root"]
    if any(k in root for k in ("/OpenAction", "/AA", "/AF", "/Collection")):
        raise ValueError("PDF contains unsupported active or embedded content.")
    names = root.get("/Names")
    if names is not None:
        names = names.get_object()
        if "/JavaScript" in names or "/EmbeddedFiles" in names:
            raise ValueError("JavaScript and embedded files are not accepted.")
    for page in reader.pages:
        if "/AA" in page or "/AF" in page:
            raise ValueError("PDF page contains unsupported actions or attachments.")
        # Reject annotations with active actions/attachments (including external links).
        for ref in page.get("/Annots", []):
            obj = ref.get_object()
            if any(k in obj for k in ("/A", "/AA", "/FS", "/AF")) or obj.get("/Subtype") in ("/FileAttachment", "/RichMedia", "/Movie", "/Sound", "/Screen", "/3D"):
                raise ValueError("PDF annotations contain unsupported actions or attachments.")
