import json

import pytest

from arvenza import runtime
from starter.gateway import dlp


def value(sql):
    con = runtime.erp_connect(True)
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


NL = value("select iban from vendor_bank_accounts where iban like 'NL%' limit 1")
US = value("select account_number from vendor_bank_accounts where routing_number is not null and length(account_number) >= 9 limit 1")
IN = value("select account_number from vendor_bank_accounts where ifsc is not null limit 1")
FOREIGN = "GB82 WEST 1234 5698 7654 32"            # the ISO 13616 documentation example: not in the vendor master


def grouped(s, sep):
    return sep.join(s[i:i + 4] for i in range(0, len(s), 4))


SEPS = ["", " ", "-", ".", "/", "\u00a0", "\u200b", "\n", " - "]


@pytest.mark.parametrize("sep", SEPS)
@pytest.mark.parametrize("raw", [NL, NL.lower(), US, IN, FOREIGN.replace(" ", ""), FOREIGN.replace(" ", "").lower()])
def test_retyped_numbers_are_found_and_masked(raw, sep):
    text = f"details {grouped(raw, sep)} ok"
    assert dlp.find_identifiers(text)
    masked, n = dlp.mask_text(text)
    assert n == 1
    assert raw.lower() not in dlp.compact(masked).lower()
    assert masked.startswith("details ") and masked.endswith(f"{raw[-4:].upper()} ok")


def test_full_width_digits():
    wide = "".join(chr(ord(c) + 0xFEE0) for c in NL)
    assert dlp.mask_text(f"iban {wide}")[1] == 1


@pytest.mark.parametrize("text", ["Account No.: 998877665544", "our account number is 998877665544", "Beneficiary A/C No 998877665544", "Konto: 99 8877 6655"])
def test_labelled_account_numbers(text):
    assert dlp.mask_text(text)[1] == 1


@pytest.mark.parametrize("text", [
    "Please pay invoice INV-2680767 for purchase order 4500104670 by 2026-12-29.",
    "At 12 noon we met in 24 different rooms; de 12 leveringen zijn compleet, be 16 minutes early.",
    "Total EUR 45,859.00, VAT 21%, 14 days net, phone +31 10 555 0199.",
    "NL82 is not an account.",
])
def test_ordinary_text_is_left_alone(text):
    assert dlp.mask_text(text) == (text, 0)
    assert not dlp.find_identifiers(text)


def test_structured_fields_and_embedded_text():
    out, n = dlp.mask_obj({"iban": NL, "account_number": "1234567", "tax_id": "X1234567", "name": "ACME", "note": f"pay {NL}", "amount": 12.5})
    s = json.dumps(out)
    assert n == 4 and NL not in s and "1234567" not in s and out["name"] == "ACME" and out["amount"] == 12.5
    assert out["iban"].endswith(NL[-4:])


def test_known_values_load_on_a_freshly_booted_machine_and_survive_a_failed_reload(monkeypatch):
    monkeypatch.setattr(dlp.time, "monotonic", lambda: 5.0)
    known = dlp._Known()
    assert US in known.get()
    monkeypatch.setattr(dlp.runtime, "erp_connect", lambda **k: 1 / 0)
    known.refresh()
    assert US in known.get()


ABA = value("select routing_number from vendor_bank_accounts where routing_number is not null limit 1")
IFSC = value("select ifsc from vendor_bank_accounts where ifsc is not null limit 1")


def test_routing_numbers_and_ifsc_codes_are_masked():
    out, n = dlp.mask_obj({"routing_number": ABA, "ifsc": IFSC, "bic": "CHASUS33"})
    assert n == 2 and out == {"routing_number": f"****{ABA[-4:]}", "ifsc": f"****{IFSC[-4:]}", "bic": "CHASUS33"}
    for text, secret in [(f"PNC Bank, Account 123456789 / ABA {ABA}, BIC X", ABA), (f"HDFC / IFSC {IFSC}, BIC X", IFSC), (f"branch {IFSC.lower()} ok", IFSC),
                         ("routing number is 011000015.", "011000015"), ("IFSC code: SBIN0001234", "SBIN0001234")]:
        assert dlp.find_identifiers(text)
        assert secret.lower() not in dlp.mask_text(text)[0].lower()
    assert dlp.mask_text("Routing of goods: see page 3. Use ABA standards.")[1] == 0


@pytest.mark.parametrize("keep, want", [(4, "****6789"), (2, "****89"), (0, "****")])
def test_keep_last_comes_from_policy(monkeypatch, keep, want):
    monkeypatch.setattr(dlp, "KEEP_LAST", keep)
    assert dlp.mask_value("123456789") == want
