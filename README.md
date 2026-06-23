# PCI-DSS Redaction Layer (`pii_guard.py`)

## Installation

Install directly from the git repository — no PyPI required:

```bash
pip install git+https://tfs.tpsonline.com/Factory/AI%20ML/_git/POCLogEmbedding
pip install git+https://tfs.tpsonline.com/Factory/AI%20ML/_git/POCLogEmbedding@pii-guard

```

To also install the optional agent/LLM dependencies (LangGraph, Ollama, GLiNER):

```bash
pip install "git+https://tfs.tpsonline.com/Factory/AI%20ML/_git/POCLogEmbedding[full]"
```

For local development (editable install):

```bash
git clone https://tfs.tpsonline.com/Factory/AI%20ML/_git/POCLogEmbedding
cd POCLogEmbedding
pip install -e .
```

> **Note:** After install, download the spaCy model once:
> ```bash
> python -m spacy download en_core_web_sm
> ```
> In air-gapped environments use the bundled wheel:
> ```bash
> pip install en_core_web_sm-3.7.1.tar.gz
> ```

**Requires Python 3.11+**

---

## Overview

`pii_guard.py` is a production-grade Data Loss Prevention (DLP) middleware that sanitizes raw C++ ATM switch logs, Redis message streams, and database dumps before they reach any downstream system or LLM pipeline. It achieves full PCI-DSS v4.0 compliance by masking all Sensitive Authentication Data (PAN, CVV, PIN, Track Data) while deliberately preserving systemic identifiers (Thread IDs, RRNs, STANs, IP addresses, procedure names) required for LLM-based AIOps observability.

**Runtime:** Python 3.11. This version is required for optimal `re` module regex performance and stable Presidio compatibility. Earlier versions are not supported.

---

## Architecture

```
Raw Log Input
│
▼
┌─────────────────────────────────────────────────┐
│                 PIIGuard.redact()               │
│                                                 │
│  Layer 1 — ISO 8583 DE Field Mapper             │
│          │                                      │
│  Layer 2 — Hex Dump ASCII Column Isolator       │
│          │                                      │
│  Layer 3 — Format-Agnostic KV Capture Engine    │
│          │                                      │
│  Layer 4 — Context-Aware Luhn / EMV Catch-All   │
│          │                                      │
│  Layer 5 — Presidio Pattern Recognizers         │
│          │                                      │
│  Audit Logger (RotatingFileHandler)             │
└─────────────────────────────────────────────────┘
│
▼
(redacted_text, [entity_types_detected])
```

---

## Components

| Component | Location | Description |
|---|---|---|
| `PIIGuard` | `pii_guard.py` | Main class. Exposes `redact(text)` which runs all 5 layers and returns the sanitized text and detected entity list. |
| `_redact_de_fields()` | `pii_guard.py` | Layer 1 — ISO 8583 DE field parser and masker. |
| `_redact_hex_dumps()` | `pii_guard.py` | Layer 2 — Hex dump ASCII column isolator with infrastructure signal whitelist. |
| `_apply_generic_kv()` | `pii_guard.py` | Layer 3 — Dynamic Key-Value capture engine using the `KV_SEP` devourer pattern. |
| `dynamic_replacer()` | `pii_guard.py` | Layer 4 — Anti-collision shield + Luhn/EMV catch-all. |
| `_build_analyzer()` | `pii_guard.py` | Layer 5 — Builds the Presidio `AnalyzerEngine` with NLP/NER disabled and custom pattern recognizers registered. |
| `audit_log` | `pii_guard.py` | Rotating file + stream logger emitting structured JSON audit events per redaction call. |

---

## How It Works

1. A raw log string is passed to `PIIGuard.redact(text)`.
2. The text passes sequentially through all 5 layers. Order is fixed — structural parsers (Layers 1 and 2) rely on positional formatting and must run before any substitution occurs.
3. Each layer appends detected entity type labels (e.g. `<PAN>`, `<CVV>`) to a running list.
4. After all layers complete, the audit logger emits a JSON event with entity frequency counts and total redaction tally.
5. The method returns `(redacted_text, unique_entity_list)`.

---

## Layers

### Layer 1 — ISO 8583 DE Field Mapper

Scans for structured `DE-XX` markers in the log line. Any DE number mapped in `SENSITIVE_DE` has its payload replaced. Empty fields are skipped. Uses `re.DOTALL` to catch multi-line field values.

**Sensitive DE Mappings:**

| DE Number | Redaction Label |
|---|---|
| 2 | `<PAN>` |
| 14 | `<EXPIRY>` |
| 34 | `<PAN_EXT>` |
| 35 | `<TRACK2>` |
| 36 | `<TRACK3>` |
| 45 | `<TRACK1>` |
| 52 | `<PIN_BLOCK>` |
| 55 | `<EMV_ICC_DATA>` |
| 57–63 | `<RESERVED_PVT>` |
| 102, 103 | `<ACCOUNT>` |

---

### Layer 2 — Hex Dump ASCII Column Isolator

Locates 16-byte raw memory buffers by their 4–8 character hex offset prefix. Evaluates the ASCII translation column against a safety whitelist. If not whitelisted, the column is replaced with `<HEX_ASCII>`.

**Infrastructure Signal Whitelist (pass-through):**

- `ARE_YOU_ALIVE`, `PING`, `PONG`, `KEEP_ALIVE`, `HEARTBEAT`, `OK`
- Columns composed entirely of spaces or dots (empty byte padding)

---

### Layer 3 — Format-Agnostic KV Capture Engine

Anchors to sensitive keyword stems and absorbs the separator using `KV_SEP` — a devourer regex that consumes any non-alphanumeric character, including binary Redis control characters (`\x1d`, `�`). Handles JSON, C++, and DB dump formats simultaneously without format-specific branching.

```python
KV_SEP = r"([^a-zA-Z0-9_<>]+(?:\d+\]\s*\[)?)"
```

**Keyword Stems Covered:**

| Category | Keywords |
|---|---|
| Track Data | `TRACK_1`, `TRACK_2`, `TRACK_3`, `TRACK_DATA` |
| PAN / Card | `PAN`, `CARD_NUMBER`, `CARD_NO`, `EXISTINGCARDNUMBER`, `INPAN` |
| Account | `ACCOUNT_ID`, `ACCOUNT_MAP`, `ACCOUNT_NUMBER`, `FROMACCOUNTNUMBER`, `TOACCOUNTNUMBER`, `ACC_NO`, `A/C` |
| Customer | `CUSTOMER_ID`, `CUST_ID`, `INCUSTOMER_ID` |
| Relationship | `RELATIONSHIP_ID`, `INRELATIONSHIP_ID` |
| Identity | `CNIC`, `CUSTOMER_CNIC`, `NATIONAL_ID` |
| PIN | `PIN`, `PIN_BLOCK`, `EPB`, `NPB`, `OPB`, `OPBLOCK`, `ENC_PIN` |
| CVV | `CVV2`, `CVC`, `CID`, `CSC`, `CAVV_DATA` |
| Balance | `AVAILABLE_BALANCE`, `LEDGER_BALANCE`, `ACTUAL_BALANCE` |

---

### Layer 4 — Context-Aware Luhn / EMV Catch-All

Scans all remaining long digit and hex strings not already redacted. Before any check, a 120-character **Anti-Collision Shield** inspects the prefix context. If a known safe key is found in the prefix, the number is preserved unconditionally.

**Safe Key Categories (Anti-Collision Shield):**

| Category | Examples |
|---|---|
| Transaction references | `rrn`, `stan`, `log_id`, `trx_log_id`, `unique_identifier` |
| ATM infrastructure | `terminal_id`, `institution_id`, `nii`, `seq_no`, `batch_no` |
| Financial / system codes | `amount`, `balance`, `fee`, `code`, `status`, `response` |
| Time | `time`, `date` |
| Processing codes | `proc_code`, `processing_code` |
| Redis stream IDs | `reply`, `reply_code`, `reply_message` |

**Checks applied to unshielded candidates (in order):**

1. Contains `=` or `D` separator → `<TRACK2_DATA>`
2. Length ≥ 40 and fully hex → `<EMV_ICC_DATA>`
3. 13–19 digits and passes Modulo-10 (Luhn) → `<PAN>`

**Luhn Guards:**

- All-zero strings always return `False` (e.g. `0000000000000000` balance placeholders)
- Zero-padded strings of 13+ digits always return `False` (CBS account reference IDs)

---

### Layer 5 — Presidio Pattern Recognizers

Final pass using Microsoft Presidio in **pattern-only mode** — NLP/NER is fully disabled to prevent hallucination on financial log data. Only the following custom recognizers are active:

| Entity | Pattern | Confidence |
|---|---|---|
| `PK_CNIC` | `\d{5}-\d{7}-\d` | 0.95 |
| `PK_IBAN` | `PK\d{2}[A-Z]{4}\d{16}` | 0.98 |
| `PK_MOBILE` | `(+92\|0)3\d{9}` | 0.92 |
| `TPS_ACCOUNT` | `TPS-[A-Z0-9]{6,12}` | 0.97 |
| `EMAIL_ADDRESS` | Standard RFC email pattern | 0.95 |
| `IBAN_CODE` | ISO 3166-1 country codes + min 11-char BBAN | 0.95 |

---

## Audit Logging

Every `redact()` call emits a structured JSON event to both stderr and a rotating file log.

```json
{
  "ts": "2025-01-15T10:23:41.002Z",
  "entities_detected": ["<PAN>", "<CVV>"],
  "entity_counts": { "<PAN>": 3, "<CVV>": 1 },
  "total_redactions": 4,
  "action": "redacted_before_llm"
}
```

| Setting | Value |
|---|---|
| Log file | `pii_guard_audit.log` (overridable via `PII_GUARD_AUDIT_LOG` env var) |
| Max file size | 10 MB |
| Rotation count | 5 files |
| Encoding | UTF-8 |

---

## Redaction Label Reference

| Data Type | PCI-DSS Requirement | Label |
|---|---|---|
| Primary Account Number | Mandatory | `<PAN>` |
| Track 1 / 2 / 3 Data | Mandatory | `<TRACK2_DATA>` |
| CVV2 / CVC / CID / CSC | Mandatory | `<CVV>` |
| PIN Block / EPB / NPB / OPB | Mandatory | `<PIN>` |
| EMV ICC Data | Mandatory | `<EMV_ICC_DATA>` |
| Card Expiry Date | Mandatory | `<EXPIRY>` |
| Account Number | Mandatory | `<ACCOUNT>` |
| CNIC / National ID | Contextual | `<CNIC>` |
| IBAN | Contextual | `<IBAN>` |
| Mobile Number | Contextual | `<PHONE>` |
| Email Address | Contextual | `<EMAIL>` |
| Hex Dump ASCII Column | Risk-based | `<HEX_ASCII>` |
| NDC Raw Payload | Risk-based | `<NDC_RAW_PAYLOAD>` |
| Comms / Master / Download Keys | Risk-based | `<COMMS_KEY>` / `<MASTER_KEY>` / `<DOWNLOAD_KEY>` |

---

## Deliberate Exemptions

| Item | Reason |
|---|---|
| IP Addresses & Ports | Not classified as cardholder data under PCI-DSS v4.0. Required by LLM for cross-node correlation. |
| Names & Physical Addresses | PCI-DSS only requires masking when stored directly with a PAN. Generic masking was found to redact C++ procedure names and file paths, destroying operational context. |
| NLP / NER (Presidio) | Disabled permanently. Statistical NLP models hallucinate on structured financial log data. Presidio is used strictly as a pattern executor. |

---

## Packages & Dependencies

| Package | Version | Purpose |
|---|---|---|
| `presidio-analyzer` | Latest | Pattern-based entity recognition (NER disabled) |
| `presidio-anonymizer` | Latest | Text anonymization using `OperatorConfig` replace operators |
| `spacy` | Latest | Required by Presidio as NLP backend (model loaded but NER not used) |
| `en_core_web_sm` | spaCy model | Loaded by `NlpEngineProvider` for Presidio initialization |
| `re` | stdlib | All regex layers — DE fields, KV capture, Luhn catch-all, hex dumps |
| `json` | stdlib | Audit log serialization |
| `logging` | stdlib | Stream and file audit handlers |
| `collections.Counter` | stdlib | Per-entity frequency counting in audit events |
| `logging.handlers.RotatingFileHandler` | stdlib | PCI-DSS compliant rotating audit log file |

**Install:**

```bash
pip install presidio-analyzer presidio-anonymizer spacy
python -m spacy download en_core_web_sm
```

**Air-gapped environments:** PCI-DSS production servers typically block outbound internet access. In that case, `en_core_web_sm` can be installed offline from a pre-downloaded `.whl` file without reaching GitHub or the spaCy CDN:

```bash
pip install en_core_web_sm-3.x.x-py3-none-any.whl
```

Download the wheel on a non-restricted machine from https://github.com/explosion/spacy-models/releases and transfer it via your standard artifact pipeline.

---

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `PII_GUARD_AUDIT_LOG` | Path for the rotating audit log file | `pii_guard_audit.log` |

---

## Usage

```python
from pii_guard import PIIGuard

guard = PIIGuard()
clean_text, detected_types = guard.redact(raw_log_text)

# Example output:
# clean_text    = "11:54:43 DEBUG sendMsg <PAN> to host for <ACCOUNT>"
# detected_types = ["<PAN>", "<ACCOUNT>"]
```

`PIIGuard` uses lazy initialization — the Presidio `AnalyzerEngine` and `AnonymizerEngine` are not built until the first call to `redact()`, keeping cold-start overhead out of import time.

---

## Sources & References

| Reference | Link |
|---|---|
| PCI-DSS v4.0 Standard | https://www.pcisecuritystandards.org/document_library |
| ISO 8583 Financial Transaction Message Format | https://www.iso.org/standard/31628.html |
| Microsoft Presidio | https://microsoft.github.io/presidio |
| Presidio Pattern Recognizers | https://microsoft.github.io/presidio/analyzer/adding_recognizers |
| Luhn Algorithm (ISO/IEC 7812-1) | https://www.iso.org/standard/39698.html |
| spaCy en_core_web_sm | https://spacy.io/models/en#en_core_web_sm |
| Python `re` — `re.error` lookbehind constraint | https://docs.python.org/3/library/re.html |
| `logging.handlers.RotatingFileHandler` | https://docs.python.org/3/library/logging.handlers.html#rotatingfilehandler |
| EMV TLV Tag Specification | https://www.emvco.com/emv-technologies/contact |
| ISO 3166-1 Country Codes (IBAN validation) | https://www.iso.org/iso-3166-country-codes.html |
