import pytest
from src.core.signature_record import parse_record, canonical_payload

def test_reject_missing_fields():
    with pytest.raises(ValueError):
        parse_record(b"{}")

def test_canonical_metadata_stable():
    x={"a":1,"b":2,"signature":"anything"}
    y={"b":2,"signature":"anything else","a":1}
    assert canonical_payload(x)==canonical_payload(y)
