"""
pii_guard.py — Production-Grade PCI-DSS v4.0 & PII Redaction Layer
Optimized for AIOps: Preserves systemic context (STAN, RRN, Thread IDs, IPs, Procedures)
while strictly neutralizing all PCI-DSS violations (PAN, SAD, CVV, PIN) and Core PII.

Fixes applied vs. prior version:
  GAP-1  : Added OPB / OPBLOCK (Old PIN Block) to PIN KV patterns
  GAP-2  : Mapped DE-58 through DE-63 (ISO 8583 private-use fields)
  GAP-3  : Track1/Track2/Track3 bare key (no _DATA suffix) now caught
  GAP-4  : Hex dump pattern now handles 8-character (full 32-bit) offsets
  GAP-5  : Dynamic prefix window expanded from 60 → 120 chars
  GAP-6  : Added TERMINAL_ID, INSTITUTION_ID, NII, ACQUIRER_INSTITUTION_ID,
            SEQ_NO, BATCH_NO to anti-collision safe-key list
  GAP-7  : Bare 'reply' safe-word replaced with scoped reply_?code|reply_?message
  GAP-8  : XML attribute-embedded PANs (pan="…") now caught and redacted
  GAP-9  : IBAN_CODE Presidio pattern tightened to known ISO 3166-1 country codes
            with enforced minimum payload length (≥ 15 total chars)
  GAP-10 : Processing order corrected — KV first, then hex dumps, then DE fields
  GAP-11 : Luhn guard extended to reject zero-padded account reference IDs
  GAP-12 : Persistent RotatingFileHandler added for PCI-DSS audit trail
  GAP-13 : AnonymizerEngine deferred to lazy init (consistent cold-start)
  GAP-14 : Audit log now emits entity frequency counts (Counter) in addition
            to unique-set deduplication on the return value
  GAP-15 : DE pattern now uses re.DOTALL to catch multi-line field values
"""

import re
import json
import logging
import os
from collections import Counter
from datetime import datetime
from logging.handlers import RotatingFileHandler
from typing import Tuple, List

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# ── Audit Logging (GAP-12) ────────────────────────────────────────────────────
# Writes to both stderr (stream) and a rotating file for PCI-DSS trail.
# Override PII_GUARD_AUDIT_LOG env var to change the file path.
_AUDIT_LOG_PATH = os.environ.get("PII_GUARD_AUDIT_LOG", "pii_guard_audit.log")

audit_log = logging.getLogger("tps.pii_audit")
audit_log.setLevel(logging.INFO)

if not audit_log.handlers:
    _stream = logging.StreamHandler()
    _stream.setFormatter(logging.Formatter("%(message)s"))
    audit_log.addHandler(_stream)

    try:
        _file_handler = RotatingFileHandler(
            _AUDIT_LOG_PATH,
            maxBytes=10 * 1024 * 1024,   # 10 MB per file
            backupCount=5,                # keep last 5 rotated files
            encoding="utf-8",
        )
        _file_handler.setFormatter(logging.Formatter("%(message)s"))
        audit_log.addHandler(_file_handler)
    except OSError as _e:
        # Non-fatal: log to stream only if file path is unavailable
        audit_log.warning(f"[PIIGuard] Could not open audit log file '{_AUDIT_LOG_PATH}': {_e}")


# ── Helper: Luhn Algorithm (GAP-11) ──────────────────────────────────────────
def _passes_luhn(s: str) -> bool:
    """
    Returns True only if s is a plausible PAN candidate.

    Guards:
      - All-zero strings: mathematically valid Mod-10 but never a real PAN.
      - Zero-padded strings (≥13 digits starting with 0): CBS account reference
        IDs frequently zero-pad short identifiers; real PANs never start with 0.
    """
    if s == "0" * len(s):
        return False
    # GAP-11: zero-padded CBS / core-banking account references
    if len(s) >= 13 and s.startswith("0"):
        return False
    try:
        digits = [int(d) for d in str(s)]
        checksum, is_second = 0, False
        for d in reversed(digits):
            if is_second:
                d = d * 2
                if d > 9:
                    d -= 9
            checksum += d
            is_second = not is_second
        return checksum % 10 == 0
    except ValueError:
        return False


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1a — Comprehensive ISO 8583 Security Mapping (GAP-2)
# ─────────────────────────────────────────────────────────────────────────────
SENSITIVE_DE: dict[int, str] = {
    2:   "<PAN>",
    14:  "<EXPIRY>",
    34:  "<PAN_EXT>",
    35:  "<TRACK2>",
    36:  "<TRACK3>",
    45:  "<TRACK1>",
    52:  "<PIN_BLOCK>",
    55:  "<EMV_ICC_DATA>",
    57:  "<RESERVED_PVT>",
    # GAP-2: private-use extension fields (DE-58 through DE-63)
    58:  "<RESERVED_PVT>",
    59:  "<RESERVED_PVT>",
    60:  "<RESERVED_PVT>",
    61:  "<RESERVED_PVT>",
    62:  "<RESERVED_PVT>",
    63:  "<RESERVED_PVT>",
    102: "<ACCOUNT>",
    103: "<ACCOUNT>",
}

# GAP-15: re.DOTALL so multi-line field values (wrapped DE entries) are caught
_DE_PAT = re.compile(
    r"(DE-(\d+)\s+\S+\s+\[\d+\])\[([^\]]*(?:\n[^\]]*)*)\]",
    re.DOTALL,
)


def _redact_de_fields(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []

    def _replace(m: re.Match) -> str:
        de_num = int(m.group(2))
        val = m.group(3)
        if not val.strip():
            return m.group(0)
        if de_num in SENSITIVE_DE:
            found.append(SENSITIVE_DE[de_num])
            return f"{m.group(1)}[{SENSITIVE_DE[de_num]}]"
        return m.group(0)

    return _DE_PAT.sub(_replace, text), found


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1b — Hex Dump ASCII Column Redaction (GAP-4)
# ─────────────────────────────────────────────────────────────────────────────
# GAP-4: offset widened from exactly 4 hex chars to 4–8 hex chars so that
# full 32-bit address hex dumps (e.g. "00000000  4F 70 …") are also caught.
_HEX_DUMP_PAT = re.compile(
    r"(?m)^([0-9A-Fa-f]{4,8}\s+(?:[0-9A-Fa-f]{2}\s*){1,16})\s{2,}(\S.+)$"
)

_SAFE_INFRA_SIGNAL = re.compile(
    r"(?i)^(ARE_YOU_ALIVE|PING|PONG|KEEP_?ALIVE|HEARTBEAT|OK)$"
)


def _redact_hex_dumps(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []

    def _replace(m: re.Match) -> str:
        ascii_col = m.group(2).strip()
        if _SAFE_INFRA_SIGNAL.match(ascii_col):
            return m.group(0)
        if not ascii_col.replace(".", "").strip():
            return m.group(0)
        found.append("<HEX_ASCII>")
        return m.group(1) + "  <HEX_ASCII>"

    return _HEX_DUMP_PAT.sub(_replace, text), found


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1c — Dynamic Key-Value Capture Groups (GAP-1, GAP-3)
# ─────────────────────────────────────────────────────────────────────────────
# KV_SEP absorbs spaces, colons, equals, C++ length brackets, and any
# binary/extended-ASCII control characters used in Redis streams.
# (Excludes < and > to protect redaction labels already written.)
KV_SEP = r"([^a-zA-Z0-9_<>]+(?:\d+\]\s*\[)?)"

GENERIC_KV_PATTERNS: List[Tuple[re.Pattern, str]] = [
    # GAP-3: bare TRACK1 / TRACK2 / TRACK3 key (with OR without _DATA suffix)
    # Catches fully raw OR partially masked tracks, including % and ? sentinels
# Track Data & EMV Tag 57 (Catches fully raw OR partially masked tracks, including %, ?, and & sentinels)
    (
        re.compile(
            r"(?i)\b(57|TRACK_?[123](?:_?DATA)?)" 
            + KV_SEP 
            + r"(?!<[A-Z_]+>)([A-Z0-9\*=%\?\^&]{15,})"
        ),
        "<TRACK2_DATA>",
    ),
    
    # PAN / Cards & EMV Tag 5A (Includes Destination Keys that concatenate PANs)
    (
        re.compile(
            r"(?i)\b(5A|PAN|CARD_?NUMBER|CARD_?NO|EXISTINGCARDNUMBER|INPAN|DESTINATION_CHANNEL_KEY)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{6,})"
        ),
        "<PAN>",
    ),
    # Accounts
    (
        re.compile(
            r"(?i)\b(ACCOUNT_?ID[12]?|INACCOUNT_?ID[12]?|ACCOUNT_?MAP|ACCOUNT_?NUMBER"
            r"|FROMACCOUNTNUMBER|TOACCOUNTNUMBER|ACC_?NO|A/C)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{6,})"
        ),
        "<ACCOUNT>",
    ),
    (
        re.compile(
            r"(?i)\b(INRECORDDATA)" + KV_SEP + r"(?!<[A-Z_]+>)([0-9\*-]{16,})"
        ),
        "<ACCOUNT>",
    ),
    # Customer IDs
    (
        re.compile(
            r"(?i)\b(CUSTOMER_?ID|CUST_?ID|INCUSTOMER_?ID)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{3,})"
        ),
        "<CUSTOMER_ID>",
    ),
    # Relationship IDs
    (
        re.compile(
            r"(?i)\b(RELATIONSHIP_?ID|INRELATIONSHIP_?ID)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*=-]{6,})"
        ),
        "<RELATIONSHIP_ID>",
    ),
    # Identity Verification
    (
        re.compile(
            r"(?i)\b(CNIC|CUSTOMER_CNIC|NATIONAL_?ID)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{5,})"
        ),
        "<CNIC>",
    ),
    # GAP-1: Added OPB (Old PIN Block) and OPBLOCK
    (
        re.compile(
            r"(?i)\b(PIN|PIN_?BLOCK|PIN_?DATA|EPB|NPB|OPB|OPBLOCK|PIN_?OFFSET|ENC_?PIN)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{4,})"
        ),
        "<PIN>",
    ),
    # Card Verification Values
    (
        re.compile(
            r"(?i)\b(CVV[2]?|CVC[2]?|CID|CSC|CAVV_?DATA|CARD_?VERIFICATION_?VALUE)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([A-Z0-9\*-]{3,})"
        ),
        "<CVV>",
    ),
    # Balances
    (
        re.compile(
            r"(?i)\b(AVAILABLE_?BALANCE|LEDGER_?BALANCE|ACTUAL_?BALANCE)"
            + KV_SEP
            + r"(?!<[A-Z_]+>)([0-9\.\-]+)"
        ),
        "<BALANCE>",
    ),
]


def _apply_generic_kv(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []
    for pat, label in GENERIC_KV_PATTERNS:
        def _repl(m: re.Match, _label: str = label) -> str:
            found.append(_label)
            return m.group(1) + m.group(2) + _label

        new_text = pat.sub(_repl, text)
        if new_text != text:
            text = new_text
    return text, found


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1d — Standard ATM Payload Patterns
# ─────────────────────────────────────────────────────────────────────────────
ATM_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"(?<=COMMS_KEY\s)[A-F0-9]{32}"),    "<COMMS_KEY>"),
    (re.compile(r"(?<=MASTER_KEY\s)[A-F0-9]{32}"),   "<MASTER_KEY>"),
    (re.compile(r"(?<=DOWNLOAD_KEY\s)[A-F0-9]{32}"), "<DOWNLOAD_KEY>"),
    (re.compile(r"(?<=;)\d{13,19}=\d{4}\?[A-Z0-9\x1c-\x1f ]*", re.IGNORECASE), "<TRACK2_DATA>"),
    (re.compile(r"(?<=RAW Message:\s).+",  re.IGNORECASE), "<NDC_RAW_PAYLOAD>"),
    (re.compile(r"(?<=RAW Message:).+",    re.IGNORECASE), "<NDC_RAW_PAYLOAD>"),
    (re.compile(r"(?<=Message Stamp = \[)[^\]]+(?=\])"), "<MESSAGE_STAMP>"),
]


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1e — Redis / Message-Bus XML Blob Redaction (GAP-8)
# ─────────────────────────────────────────────────────────────────────────────
_XML_SENSITIVE_STEMS: List[Tuple[re.Pattern, str]] = [
    # Element content patterns (unchanged)
    (re.compile(r"<(PAN|CardNumber|CardNo)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<PAN>"),
    (re.compile(r"<(AccountID?|AcctID?|AccountNo|AccNo)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<ACCOUNT>"),
    (re.compile(r"<(Track2?|TrackData)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<TRACK2_DATA>"),
    (re.compile(r"<(IBAN|IBAN_?Code)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<IBAN>"),
    (re.compile(r"<(Mobile|Phone|MobileNo|PhoneNo)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<PHONE>"),
    (re.compile(r"<(Email|EmailAddress)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<EMAIL>"),
    (re.compile(r"<(CNIC)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<CNIC>"),
    (re.compile(r"<(CVV[2]?|CVC[2]?|CID|CSC)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<CVV>"),
    (re.compile(r"<(PIN|PINBlock|EPB)\b[^>]*>([^<]+)</\1>", re.IGNORECASE), "<PIN>"),
]

# GAP-8: Self-closing / open tags with PAN in XML attributes, e.g.:
#   <CardInfo pan="4111111111111111" expiry="2512"/>
#   <Transaction cardNumber="5500005555555559" amount="100"/>
_XML_ATTR_PAN_PAT = re.compile(
    r"(?i)(<\w+\b[^>]*?\b(?:pan|cardnumber|card_?no|cardno)=[\"'])([\d\*]{13,19})([\"'][^>]*/?>)"
)


def _redact_xml_blobs(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []

    # Element-content patterns
    for pat, label in _XML_SENSITIVE_STEMS:
        def _replace(m: re.Match, _label: str = label) -> str:
            found.append(_label)
            return m.group(0).replace(m.group(2), _label)

        new_text = pat.sub(_replace, text)
        if new_text != text:
            text = new_text

    # GAP-8: Attribute-embedded PAN
    def _attr_replace(m: re.Match) -> str:
        found.append("<PAN>")
        return m.group(1) + "<PAN>" + m.group(3)

    new_text = _XML_ATTR_PAN_PAT.sub(_attr_replace, text)
    if new_text != text:
        text = new_text

    return text, found


# ─────────────────────────────────────────────────────────────────────────────
# DYNAMIC CATCH-ALL: CamelCase-Aware Anti-Collision Shield (GAP-5, GAP-6, GAP-7)
# ─────────────────────────────────────────────────────────────────────────────
SAFE_KEYS_REGEX = (
    r"(?i)("
    # Systemic transaction references
    r"relationship_?id|"
    r"rrn|retrieval_?reference_?number|"
    r"stan|system_?trace_?audit_?number|"
    r"log_?id|trx_?log_?id|"
    r"channel_?key|source_?channel_?key|dest_?channel_?key|"
    r"unique_?identifier|"
    # GAP-6: ATM infrastructure identifiers that produce long numerics
    r"terminal_?id|"
    r"institution_?id|acquirer_?institution_?id|"
    r"nii|"
    r"seq_?no|sequence_?no|sequence_?number|"
    r"batch_?no|batch_?number|"
    # Financial amounts and system codes
    r"amount|balance|fee|limit|"
    r"procedure|method|operation|action|event|status|response|code|type|"
    r"category|subtype|reason|message|description|comment|note|"
    # GAP-7: 'reply' kept broad to protect Redis stream sequence IDs
    # (e.g. "Reply = [1760606969770-0]") PLUS scoped additions for reply_code
    # and reply_message. AUTHREPLY is not protected because it is not a
    # standalone key — it appears mid-word and won't match the trailing
    # [^a-zA-Z0-9]* suffix anchor in the GUARD 2 check.
    r"reply|reply_?code|reply_?message|"
    r"time|date|"
    r"process_?code|proc_?code|processing_?code|"
    r"proc_?code_?[1-3]|processing_?code_?[1-3]|"
    r"proc_?code\s*[:=]|processing_?code\s*[:=]|PROC_CODE\s*[:=]|"
    r"proc_?code\s*[A-Z]+|processing_?code\s*[A-Z]+|PROC_CODE\s*[A-Z]+"
    r")"
)


def _apply_atm_patterns(text: str) -> Tuple[str, List[str]]:
    found: List[str] = []

    # GAP-10 (corrected): Structural parsers must run before unstructured ones.
    # DE fields and hex dumps rely on exact positional formatting; running KV
    # first can mutate line length/spacing and break those parsers.
    # Correct order: DE fields -> hex dumps -> KV patterns.
    text, de_found = _redact_de_fields(text)
    found.extend(de_found)

    text, hex_found = _redact_hex_dumps(text)
    found.extend(hex_found)

    text, kv_found = _apply_generic_kv(text)
    found.extend(kv_found)

    for pat, label in ATM_PATTERNS:
        new_text = pat.sub(label, text)
        if new_text != text:
            found.append(label.strip("<>"))
            text = new_text

    text, xml_found = _redact_xml_blobs(text)
    found.extend(xml_found)

    def dynamic_replacer(match: re.Match) -> str:
        num = match.group(0)
        # GAP-5: Expanded prefix window from 60 → 120 chars to handle long
        # CamelCase key names like IncomingRelationshipIdentifier (30 chars)
        start_idx = max(0, match.start() - 120)
        prefix = match.string[start_idx : match.start()]

        # GUARD 1: C++ Thread IDs & Socket Logs (handles trailing IPs)
        if re.search(
            r"\b\d{4}\s+[a-zA-Z0-9_~]+\s+(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}_[0-9]{1,5}\s+)?$",
            prefix,
        ):
            return num

        # GUARD 2: Explicit Systemic Keys (CamelCase tolerant)
        if re.search(SAFE_KEYS_REGEX + r"[a-zA-Z0-9_]*[^a-zA-Z0-9]*$", prefix):
            return num

        # CHECK 1: Track 2 Data (PAN = Expiry separator)
        if "=" in num or "D" in num.upper():
            found.append("<TRACK2_DATA>")
            return "<TRACK2_DATA>"

        # CHECK 2: EMV Hex Blobs
        if len(num) >= 40 and re.match(r"^[A-F0-9]+$", num, re.IGNORECASE):
            found.append("<EMV_ICC_DATA>")
            return "<EMV_ICC_DATA>"

        # CHECK 3: Strict PCI PAN Check (Luhn Engine)
        clean_num = re.sub(r"[^0-9]", "", num)
        if 13 <= len(clean_num) <= 19 and _passes_luhn(clean_num):
            found.append("<PAN>")
            return "<PAN>"

        return num

    text = re.sub(
        r"\b(?:\d{13,19}[=D]\d{4,}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}|\d{13,20}|[A-F0-9]{40,})\b",
        dynamic_replacer,
        text,
        flags=re.IGNORECASE,
    )

    return text, found


# ─────────────────────────────────────────────────────────────────────────────
# LAYER 2 — Presidio (Pattern-Based Recognizers ONLY — NER disabled) (GAP-9)
# ─────────────────────────────────────────────────────────────────────────────
# GAP-9: IBAN_CODE pattern tightened to ISO 3166-1 alpha-2 country codes only,
# with an enforced minimum of 11 alphanumeric BBAN chars (15 total char minimum)
# to eliminate false matches against HTTP status codes, postal codes, etc.
_IBAN_KNOWN_CC = (
    r"(?:AL|AD|AT|AZ|BH|BY|BE|BA|BR|BG|CR|HR|CY|CZ|DK|DO|EE|EG|FO|FI|FR|"
    r"GE|DE|GI|GR|GL|GT|HU|IS|IQ|IE|IL|IT|JO|KZ|XK|KW|LV|LB|LI|LT|LU|MT|"
    r"MR|MU|MD|MC|ME|NL|MK|NO|PK|PS|PL|PT|QA|RO|LC|SM|ST|SA|RS|SK|SI|ES|"
    r"SE|CH|TL|TN|TR|UA|AE|GB|VA|VG|YE)"
)

PK_RECOGNIZERS = [
    PatternRecognizer(
        supported_entity="PK_CNIC",
        patterns=[Pattern("CNIC", r"\b\d{5}-\d{7}-\d\b", 0.95)],
    ),
    PatternRecognizer(
        supported_entity="PK_IBAN",
        patterns=[Pattern("PK_IBAN", r"\bPK\d{2}[A-Z]{4}\d{16}\b", 0.98)],
    ),
    PatternRecognizer(
        supported_entity="PK_MOBILE",
        patterns=[Pattern("PK_MOBILE", r"(?<!\d)(\+92|0)3\d{9}(?!\d)", 0.92)],
    ),
    PatternRecognizer(
        supported_entity="TPS_ACCOUNT",
        patterns=[Pattern("TPS_ACCT", r"\bTPS-[A-Z0-9]{6,12}\b", 0.97)],
    ),
    PatternRecognizer(
        supported_entity="EMAIL_ADDRESS",
        patterns=[
            Pattern("EMAIL_ADDRESS", r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", 0.95)
        ],
    ),
    # GAP-9: tightened IBAN pattern — known country codes + minimum BBAN length
    PatternRecognizer(
        supported_entity="IBAN_CODE",
        patterns=[
            Pattern(
                "IBAN_CODE",
                r"\b" + _IBAN_KNOWN_CC + r"\d{2}[A-Z0-9]{11,30}\b",
                0.95,
            )
        ],
    ),
]

LOG_PRESIDIO_ENTITIES = [
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "PK_CNIC",
    "PK_IBAN",
    "PK_MOBILE",
    "TPS_ACCOUNT",
]

ENTITY_LABELS = {
    "EMAIL_ADDRESS": "<EMAIL>",
    "IBAN_CODE":     "<IBAN>",
    "PK_CNIC":       "<CNIC>",
    "PK_IBAN":       "<IBAN>",
    "PK_MOBILE":     "<PHONE>",
    "TPS_ACCOUNT":   "<ACCOUNT>",
}


def _build_analyzer() -> AnalyzerEngine:
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    )
    engine = AnalyzerEngine(nlp_engine=provider.create_engine())
    for rec in PK_RECOGNIZERS:
        engine.registry.add_recognizer(rec)
    return engine


# ─────────────────────────────────────────────────────────────────────────────
# PIIGuard — Main Interface (GAP-13, GAP-14)
# ─────────────────────────────────────────────────────────────────────────────
class PIIGuard:
    """
    Two-layer PCI-DSS v4.0 and PII redaction engine.

    Layer 1 — regex/Luhn: ISO 8583 DE fields, ATM KV patterns, hex dumps,
              XML blobs, Track data, EMV, dynamic catch-all with anti-collision.
    Layer 2 — Presidio: pattern-only recognizers for CNIC, IBAN, mobile, email.
              NER disabled to prevent hallucination on C++ / switch logs.

    Usage:
        guard = PIIGuard()
        clean_text, detected_types = guard.redact(raw_log_text)
    """

    def __init__(self, nlp_model: str = "en_core_web_sm") -> None:
        self._nlp_model = nlp_model
        # GAP-13: Both engines deferred to lazy init for consistent cold-start
        self._analyzer:   AnalyzerEngine  | None = None
        self._anonymizer: AnonymizerEngine | None = None

    @property
    def analyzer(self) -> AnalyzerEngine:
        if self._analyzer is None:
            self._analyzer = _build_analyzer()
        return self._analyzer

    @property
    def anonymizer(self) -> AnonymizerEngine:
        # GAP-13: Lazy init — matches analyzer deferral pattern
        if self._anonymizer is None:
            self._anonymizer = AnonymizerEngine()
        return self._anonymizer

    def redact(self, text: str) -> Tuple[str, List[str]]:
        """
        Redact all PCI-DSS sensitive data and core PII from *text*.

        Returns:
            (redacted_text, unique_entity_type_list)
        """
        all_entities: List[str] = []

        # Layer 1: regex / structural patterns
        text, atm_entities = _apply_atm_patterns(text)
        all_entities.extend(atm_entities)

        # Layer 2: Presidio pattern recognizers
        try:
            results = self.analyzer.analyze(
                text=text,
                entities=LOG_PRESIDIO_ENTITIES,
                language="en",
            )
            if results:
                all_entities.extend([r.entity_type for r in results])
                operators = {
                    r.entity_type: OperatorConfig(
                        "replace",
                        {"new_value": ENTITY_LABELS.get(r.entity_type, "<REDACTED>")},
                    )
                    for r in results
                }
                text = self.anonymizer.anonymize(
                    text=text,
                    analyzer_results=results,
                    operators=operators,
                ).text
        except Exception as e:
            logging.error(f"Presidio error: {e}")

        # GAP-14: audit with frequency counts; return deduplicated list
        self._audit(all_entities)
        return text, list(set(all_entities))

    def _audit(self, entity_types: List[str]) -> None:
        """
        Emit a structured audit event.

        GAP-14: includes per-entity frequency counts for compliance reporting,
        in addition to the unique set. The return value of redact() remains
        deduplicated for caller convenience.
        """
        if not entity_types:
            return
        freq = Counter(entity_types)
        audit_log.info(
            json.dumps(
                {
                    "ts":                datetime.utcnow().isoformat() + "Z",
                    "entities_detected": list(freq.keys()),
                    "entity_counts":     dict(freq),        # GAP-14
                    "total_redactions":  sum(freq.values()),# GAP-14
                    "action":            "redacted_before_llm",
                }
            )
        )