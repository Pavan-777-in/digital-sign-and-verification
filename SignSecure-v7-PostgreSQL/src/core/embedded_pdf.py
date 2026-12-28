"""Embedded CMS signature using RSA-PSS/SHA-256; no handwritten image or public code."""
from io import BytesIO
from pypdf import PdfReader
from cryptography.hazmat.primitives import serialization

def signature_box(pdf_bytes):
    reader=PdfReader(BytesIO(pdf_bytes),strict=True)
    if reader.is_encrypted or not reader.pages:
        raise ValueError("Use an unsigned, unencrypted PDF.")
    for field in (reader.get_fields() or {}).values():
        if field.get("/FT")=="/Sig" and field.get("/V") is not None:
            raise ValueError("PDF already has a signature; use its unsigned original.")
    page=reader.pages[-1]
    crop=page.cropbox
    left,bottom,right,top=map(float,(crop.left,crop.bottom,crop.right,crop.top))
    width,height=right-left,top-bottom
    if width<160 or height<100:
        raise ValueError("Last page is too small for a digital signature panel.")
    # PyHanko signature widget in original PDF coordinates (preserves PDF bytes
    # as the first revision); rotate the chosen corner into the display view.
    rotation=int(page.rotation or 0)%360
    visual_width,visual_height=(height,width) if rotation in (90,270) else (width,height)
    pw=min(245,visual_width*.55); ph=min(75,visual_height*.35); m=12
    if rotation==0: box=(right-m-pw,bottom+m,right-m,bottom+m+ph)
    elif rotation==90: box=(right-m-ph,top-m-pw,right-m,top-m)
    elif rotation==180: box=(left+m,top-m-ph,left+m+pw,top-m)
    else: box=(left+m,bottom+m,left+m+ph,bottom+m+pw)
    return tuple(round(v) for v in box)

def embed_pdf_signature(pdf_bytes,private_key,certificate,document_id):
    from asn1crypto import keys,x509
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields,signers
    from pyhanko import stamp
    from pyhanko_certvalidator.registry import SimpleCertificateStore
    key_der=private_key.private_bytes(serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    cert_der=certificate.public_bytes(serialization.Encoding.DER)
    signer=signers.SimpleSigner(signing_cert=x509.Certificate.load(cert_der),
        signing_key=keys.PrivateKeyInfo.load(key_der),
        cert_registry=SimpleCertificateStore(),prefer_pss=True)
    writer=IncrementalPdfFileWriter(BytesIO(pdf_bytes))
    field_name="SignSecure_"+document_id
    meta=signers.PdfSignatureMetadata(field_name=field_name,md_algorithm="sha256",
        reason="Digitally signed using SignSecure",subfilter=fields.SigSeedSubFilter.ADOBE_PKCS7_DETACHED)
    spec=fields.SigFieldSpec(sig_field_name=field_name,on_page=-1,box=signature_box(pdf_bytes))
    output=BytesIO()
    style=stamp.TextStampStyle(stamp_text="Digitally signed by %(signer)s\nSigned at %(ts)s")
    signers.PdfSigner(meta,signer=signer,new_field_spec=spec,stamp_style=style).sign_pdf(writer,output=output)
    return output.getvalue()

def validate_embedded_signature(pdf_bytes,cert_der,document_id):
    """Verify certificate pin, CMS signature, integrity, entire file coverage."""
    from asn1crypto import x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    reader=PdfFileReader(BytesIO(pdf_bytes),strict=True)
    signatures=reader.embedded_signatures
    if len(signatures)!=1 or signatures[0].field_name!="SignSecure_"+document_id:
        return False
    embedded=signatures[0]
    if embedded.signer_cert.dump()!=cert_der:
        return False
    context=ValidationContext(trust_roots=[x509.Certificate.load(cert_der)],allow_fetching=False)
    status=validate_pdf_signature(embedded,signer_validation_context=context)
    return bool(status.intact and status.valid and status.trusted and status.bottom_line
                and status.coverage.name=="ENTIRE_FILE")
