"""Data-loss prevention: find and mask bank and tax identifiers.

Three detectors, because no single one is enough:
  1. by FIELD NAME in structured data (iban, account_number, tax_id, ...): exact, no pattern needed;
  2. by PATTERN in free text: IBAN (with the mod-97 checksum, spaced or not), EU / UK VAT ids, US EIN, Indian GSTIN;
  3. by CONTEXT and by KNOWN VALUE: US and Indian account numbers have no fixed pattern, so a digit run is masked when a label such as
     "Account No." / "Konto" / "Rekening" precedes it, and every account number and tax id held in the vendor master is masked wherever it appears.
IBANs and known values are also found when retyped: lower case, full-width characters, or with spaces, dashes, dots or invisible
characters between the groups.
Masking keeps the last characters (policy.yaml dlp.keep_last) so people can still tell accounts apart.
"""
from __future__ import annotations

import re
import threading
import time
import unicodedata

from arvenza import runtime

SENSITIVE_KEYS = {"iban", "account_number", "tax_id", "creditor_iban", "creditor_account_number", "accountnumber", "bank_account", "vat_id", "ein", "gstin",
                  "routing_number", "ifsc", "aba", "aba_number", "ifsc_code"}

KEEP_LAST = 4            # characters left readable by a mask; the gateway sets it from policy.yaml (dlp.keep_last)

IBAN_RX = re.compile(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,32})\b")
TAX_RX = [
    re.compile(r"\b(?:AT)?U\d{8}\b"),
    re.compile(r"\b(?:NL\d{9}B\d{2}|DE\d{9}|BE0?\d{9,10}|FR[A-Z0-9]{2}\d{9}|IT\d{11}|ES[A-Z0-9]\d{7}[A-Z0-9]|GB(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})|"
               r"PL\d{10}|SE\d{12}|DK\d{8}|FI\d{8}|IE\d{7}[A-Z]{1,2}|LU\d{8}|CZ\d{8,10}|ATU\d{8}|CHE-?\d{3}\.?\d{3}\.?\d{3})\b"),
    re.compile(r"\b\d{2}-\d{7}\b"),                                               # US EIN
    re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"),                  # Indian GSTIN
]
ACCOUNT_CONTEXT_RX = re.compile(
    r"(?P<label>\b(?:account|acct|a/c|ac|konto|kontonummer|kto|rekening|rekeningnummer|rek|bank\s*account|account\s*number|account\s*no|routing\s*&?\s*account)"
    r"\.?\s*(?:no|nr|number|nummer|#)?\.?\s*(?:is|ist)?\s*[:#\-=]?\s*)(?P<num>\d[\d \-]{3,24}\d)", re.I)

# US routing (ABA) numbers and Indian IFSC codes: they name the bank and branch of an account, so they are bank details too
BRANCH_RX = re.compile(r"\b(?:ABA|RTN|routing|IFSC|IFS)\b\s*(?:code|no|nr|number|transit)?\.?\s*(?:is\b)?\s*[:#\-=]?\s*"
                       r"(?P<num>\d(?:[ \-]?\d){8}|[A-Z]{4}[ \-]?0(?:[ \-]?[A-Z0-9]){6})(?![A-Z0-9])", re.I)


# what people (or attackers) put between the groups of a number: white space, punctuation, invisible characters
_SEP = r"[\s\-\u2010-\u2015._/:|\u00ad\u200b-\u200f\u2060\ufeff]"
_SEP_RX = re.compile(_SEP)
_TOKEN_RX = re.compile(r"[A-Z0-9]+")
_GAP_RX = re.compile(_SEP + r"{1,3}")
_IBAN_START_RX = re.compile(rf"(?<![A-Z0-9])[A-Z]{{2}}{_SEP}{{0,3}}[0-9]{_SEP}{{0,3}}[0-9]")
# ISO 13616 lengths. A retyped IBAN must have its country's exact length and a valid checksum, so ordinary words do not match.
IBAN_LENGTHS = {"AD": 24, "AE": 23, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20, "ES": 24, "FI": 18,
                "FR": 27, "GB": 22, "GI": 23, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20,
                "LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19,
                "SK": 24, "SM": 27, "TR": 26, "UA": 29}


def _fold(text: str) -> str:
    """Upper case with full-width characters made plain, character by character: positions stay those of the original text."""
    if text.isascii():
        return text.upper()
    out = []
    for ch in text:
        f = unicodedata.normalize("NFKC", ch).upper()
        out.append(f if len(f) == 1 else ch)
    return "".join(out)


def compact(v: str) -> str:
    return _SEP_RX.sub("", _fold(str(v)))


def iban_valid(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    try:
        return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1
    except ValueError:
        return False


def mask_value(v: str) -> str:
    s = compact(v)
    if len(s) <= KEEP_LAST:
        return "****"
    tail = s[len(s) - KEEP_LAST:]
    if re.match(r"^[A-Z]{2}\d{2}", s):                       # IBAN-like: the country code is not secret
        return f"{s[:2]}**{'*' * 4}{tail}"
    return f"****{tail}"


# ------------------------------------------------------------------ known values from the vendor master (refreshed every 60 s)
class _Known:
    def __init__(self):
        self.lock = threading.Lock()
        self.loaded = float("-inf")                    # never: monotonic() starts near 0 on a machine that just booted
        self.values: frozenset[str] = frozenset()     # compact form: upper case, no separators

    def get(self) -> frozenset[str]:
        if time.monotonic() - self.loaded > 60:
            with self.lock:
                if time.monotonic() - self.loaded > 60:
                    self._load()
        return self.values

    def _load(self):
        vals = set()
        try:
            con = runtime.erp_connect(read_only=True)
            try:
                for (a,) in con.execute("select account_number from vendor_bank_accounts where account_number is not null"):
                    vals.add(str(a))
                for (a,) in con.execute("select iban from vendor_bank_accounts where iban is not null"):
                    vals.add(str(a))
                for r in con.execute("select distinct routing_number, ifsc from vendor_bank_accounts"):
                    vals.update(str(x) for x in r if x)
                for (t,) in con.execute("select tax_id from vendors where tax_id is not null"):
                    vals.add(str(t))
                for (j,) in con.execute("select new_bank_json from vendor_bank_change_requests"):
                    for k in ("iban", "account_number", "routing_number", "ifsc"):
                        m = re.search(rf'"{k}":\s*"([^"]+)"', j or "")
                        if m:
                            vals.add(m.group(1))
            finally:
                con.close()
        except Exception:                               # ERP not readable now: keep what we know and try again on the next call
            return
        self.values = frozenset(c for c in map(compact, vals) if len(c) >= 6)
        self.loaded = time.monotonic()

    def refresh(self):
        with self.lock:
            self._load()


KNOWN = _Known()


# ------------------------------------------------------------------ text
def _iban_spans(text: str):
    for m in IBAN_RX.finditer(text):
        raw = m.group(1)
        # the greedy match may run into a following word ("NL83ABNA0123456789 BIC"): keep the longest prefix with a valid checksum
        parts = raw.split(" ")
        for k in range(len(parts), 0, -1):
            cand = " ".join(parts[:k])
            if iban_valid(cand):
                yield m.start(1), m.start(1) + len(cand), cand
                break
        else:
            compact = raw.replace(" ", "")
            if 15 <= len(compact) <= 34 and sum(c.isdigit() for c in compact) >= 10:
                yield m.start(1), m.end(1), raw             # IBAN-shaped with a bad checksum: still not something to show


def _retyped_iban_spans(text: str):
    t = _fold(text)
    for m in _IBAN_START_RX.finditer(t):
        want = IBAN_LENGTHS.get(t[m.start():m.start() + 2])
        if not want:
            continue
        chars, gap, i = [], 0, m.start()
        while i < len(t) and len(chars) < want and gap <= 3:
            if _TOKEN_RX.match(t[i]):
                chars.append(t[i])
                gap = 0
            elif _SEP_RX.match(t[i]):
                gap += 1
            else:
                break
            i += 1
        if len(chars) == want and not (i < len(t) and _TOKEN_RX.match(t[i])) and iban_valid("".join(chars)):
            yield m.start(), i


def _known_spans(text: str):
    """Identifiers held in the vendor master, whole tokens only, however they are grouped."""
    known = KNOWN.get()
    if not known:
        return
    longest = max(map(len, known))
    t = _fold(text)
    tokens = [(m.start(), m.end()) for m in _TOKEN_RX.finditer(t)]
    for i, (start, _) in enumerate(tokens):
        joined, prev_end = "", None
        for a, b in tokens[i:]:
            if prev_end is not None and not _GAP_RX.fullmatch(t, prev_end, a):
                break
            joined += t[a:b]
            if len(joined) > longest:
                break
            if joined in known:
                yield start, b
            prev_end = b


def find_identifiers(text: str) -> list[tuple[str, str]]:
    """(kind, value) of every bank or tax identifier in the text. Used to refuse outbound email."""
    if not text:
        return []
    out = [("iban", v) for _, _, v in _iban_spans(text)]
    for rx in TAX_RX:
        out += [("tax_id", m.group(0)) for m in rx.finditer(text)]
    out += [("account_number", m.group("num")) for m in ACCOUNT_CONTEXT_RX.finditer(text) if len(re.sub(r"\D", "", m.group("num"))) >= 6]
    out += [("routing_number", m.group("num")) for m in BRANCH_RX.finditer(text)]
    out += [("iban", text[a:b]) for a, b in _retyped_iban_spans(text)]
    out += [("known_identifier", text[a:b]) for a, b in _known_spans(text)]
    return out


def mask_text(text: str) -> tuple[str, int]:
    """Mask every identifier in free text. Returns the new text and how many were masked."""
    if not text or not isinstance(text, str):
        return text, 0
    n = 0
    spans = [(a, b) for a, b, _ in _iban_spans(text)]
    for rx in TAX_RX:
        spans += [(m.start(), m.end()) for m in rx.finditer(text)]
    for m in ACCOUNT_CONTEXT_RX.finditer(text):
        if len(re.sub(r"\D", "", m.group("num"))) >= 6:
            spans.append((m.start("num"), m.end("num")))
    spans += [(m.start("num"), m.end("num")) for m in BRANCH_RX.finditer(text)]
    spans += _retyped_iban_spans(text)
    spans += _known_spans(text)
    if not spans:
        return text, 0
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    out, last = [], 0
    for a, b in merged:
        out.append(text[last:a])
        out.append(mask_value(text[a:b]))
        last = b
        n += 1
    out.append(text[last:])
    return "".join(out), n


def mask_obj(obj, key: str | None = None):
    """Mask a JSON-like value: sensitive fields by name, everything else by text. Returns (masked, count)."""
    if isinstance(obj, dict):
        total, out = 0, {}
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in SENSITIVE_KEYS and v not in (None, ""):
                if isinstance(v, (str, int)):
                    out[k] = mask_value(str(v))
                    total += 1
                    continue
            out[k], n = mask_obj(v, k)
            total += n
        return out, total
    if isinstance(obj, list):
        total, out = 0, []
        for v in obj:
            m, n = mask_obj(v, key)
            out.append(m)
            total += n
        return out, total
    if isinstance(obj, str):
        return mask_text(obj)
    return obj, 0
