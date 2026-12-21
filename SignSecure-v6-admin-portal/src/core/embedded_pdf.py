"""Actual PDF CMS signature using pyHanko; a handwritten stamp on the existing last page."""
from io import BytesIO
from pypdf import PdfReader, PdfWriter
from cryptography.hazmat.primitives import serialization


def prepare_signature_page(pdf_bytes, signature_image, code):
    from reportlab.pdfgen import canvas
    from reportlab.lib.utils import ImageReader
    from src.core.signature_image import normalize_signature
    reader = PdfReader(BytesIO(pdf_bytes), strict=True)
    for field in (reader.get_fields() or {}).values():
        if field.get("/FT") == "/Sig" and field.get("/V") is not None:
            raise ValueError("This PDF already contains a signature; use its unsigned original.")
    writer = PdfWriter(clone_from=reader)
    page = writer.pages[-1]
    if page.rotation:
        page.transfer_rotation_to_content()
    crop = page.cropbox
    width, height = float(crop.width), float(crop.height)
    if width < 160 or height < 100:
        raise ValueError("Last page is too small for the signature stamp.")
    margin = 18
    stamp_width = min(150, width * 0.38)
    stamp_height = min(55, height * 0.15)
    x = width - margin - stamp_width
    overlay = BytesIO()
    c = canvas.Canvas(overlay, pagesize=(width, height))
    c.drawImage(ImageReader(BytesIO(normalize_signature(signature_image))), x, margin + 13,
                width=stamp_width, height=stamp_height, preserveAspectRatio=True,
                anchor='se', mask='auto')
    c.setFont('Helvetica', 8)
    c.drawRightString(width - margin, margin, 'Verification: ' + code)
    c.save()
    overlay.seek(0)
    page.merge_translated_page(PdfReader(overlay).pages[0], float(crop.left), float(crop.bottom))
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


def embed_pdf_signature(prepared_pdf, private_key, certificate, code):
    from asn1crypto import keys, x509
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    key_der = private_key.private_bytes(serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    cert_der = certificate.public_bytes(serialization.Encoding.DER)
    signer = signers.SimpleSigner(
        signing_cert=x509.Certificate.load(cert_der),
        signing_key=keys.PrivateKeyInfo.load(key_der),
        cert_registry=SimpleCertificateStore(),
        prefer_pss=True,
    )
    writer = IncrementalPdfFileWriter(BytesIO(prepared_pdf))
    field_name = "SignSecure_" + code
    meta = signers.PdfSignatureMetadata(
        field_name=field_name, md_algorithm="sha256",
        reason="SignSecure verification code " + code,
        subfilter=fields.SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
    )
    # The handwritten appearance is already part of the signed page content.
    # Use an invisible PDF signature field to avoid a second visible box.
    spec = fields.SigFieldSpec(sig_field_name=field_name, on_page=-1, box=(0, 0, 0, 0))
    out = BytesIO()
    signers.PdfSigner(meta, signer=signer, new_field_spec=spec).sign_pdf(writer, output=out)
    return out.getvalue()


def validate_embedded_signature(pdf_bytes, cert_der, code):
    """Require trusted pinned certificate, signature intact, full-file coverage."""
    from asn1crypto import x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    pinned_cert = x509.Certificate.load(cert_der)
    reader = PdfFileReader(BytesIO(pdf_bytes), strict=True)
    signatures = reader.embedded_signatures
    if len(signatures) != 1 or signatures[0].field_name != "SignSecure_" + code:
        return False
    embedded = signatures[0]
    if embedded.signer_cert.dump() != cert_der:
        return False
    context = ValidationContext(trust_roots=[pinned_cert], allow_fetching=False)
    status = validate_pdf_signature(embedded, signer_validation_context=context)
    return bool(status.intact and status.valid and status.trusted and status.bottom_line
                and status.coverage.name == "ENTIRE_FILE")
