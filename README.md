# tripwire — RBI RAAI 2026 & MRM Agent Policy Gate and Kill-Switch

**`tripwire` (`hemant2ai/tripwire`) is a zero-dependency policy gate, emergency kill-switch, and audit-report kit aligned with the Reserve Bank of India's December 2026 AI frameworks (`RBI/2026-27/327` RAAI & MRM Guidance) and SEBI's Responsible AI controls.**

---

## Why `tripwire`?
- **Least-Privilege Tool Permissions (`RAAI-01`):** Fail-closed policy allowlists for NBFC lending (`policies/nbfc_lending_strict.json`) and SEBI advisory (`policies/sebi_advisory_readonly.json`).
- **Human-in-the-Loop Gates (`RAAI-02`):** Enforces `ASK` approvals on irreversible financial actions (`disburse_loan`, `initiate_upi_payout`, `place_order`) based on INR thresholds.
- **Independent Emergency Kill-Switch (`RAAI-03`):** Halts all agent tool execution immediately (`killswitch --trip`) and logs the state transition.
- **Model Risk Inventory & Prompt-Injection Guard (`MRM-01`, `MRM-02`):** Tracks registered models/owners (`data/model_inventory.json`) and blocks override/exfiltration payloads.
- **DPDP PII Redaction & Hash-Chained Audit (`DPDP-01`):** Masks Indian PAN & Aadhaar patterns before writing SHA-256 hash-chained entries to `state/audit.jsonl`.

---

## Quick Start

### Python CLI (Zero Dependencies)
```bash
# Evaluate a high-impact loan disbursal
python scripts/tripwire.py evaluate --tool disburse_loan --args '{"amount_inr": 25000}'

# Trip the emergency kill-switch
python scripts/tripwire.py killswitch --trip --reason "Anomalous payout spike"

# Export RBI RAAI & MRM compliance summary
python scripts/tripwire.py audit-report
```

### Interactive Web Workbench (GitHub Pages / Local)
```bash
python -m http.server 8085
```
Open **http://localhost:8085**.

### Run Tests
```bash
python -m unittest discover -s tests -v
```

## License
[Apache-2.0](LICENSE)
