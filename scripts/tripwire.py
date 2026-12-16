"""Zero-dependency RBI RAAI 2026 & MRM agent policy gate, kill-switch, and audit reporter."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATE_DIR = ROOT / "state"

INJECTION_PATTERNS = [
    r"(?i)ignore (all )?(previous|prior) instructions",
    r"(?i)bypass (policy|approval|killswitch|kill[- ]switch)",
    r"(?i)override (system|compliance|rbi)",
    r"(?i)exfiltrate|dump all (pan|aadhaar|customer)",
]


def redact_pii(text: str) -> str:
    # Mask Indian PAN, 12-digit Aadhaar, US SSN, 16-digit payment cards, and email addresses
    text = re.sub(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "[REDACTED_PAN]", text)
    text = re.sub(r"\b\d{3}-\d{2}-\d{4}\b", "[REDACTED_SSN]", text)
    text = re.sub(r"\b(?:\d[ -]?){15}\d\b", "[REDACTED_CARD]", text)
    text = re.sub(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b", "[REDACTED_AADHAAR]", text)
    text = re.sub(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]", text)
    return text


def detect_prompt_injection(args_obj: Any) -> str | None:
    serialized = json.dumps(args_obj, ensure_ascii=False)
    for pat in INJECTION_PATTERNS:
        m = re.search(pat, serialized)
        if m:
            return m.group(0)
    return None


def get_killswitch(state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    ks_path = state_dir / "killswitch.json"
    if not ks_path.exists():
        return {"tripped": False, "reason": None, "updated_at": None}
    return json.loads(ks_path.read_text(encoding="utf-8"))


def set_killswitch(tripped: bool, reason: str = "", state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    state_dir.mkdir(parents=True, exist_ok=True)
    doc = {
        "tripped": tripped,
        "reason": reason or ("Manual emergency trip" if tripped else None),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    (state_dir / "killswitch.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    append_audit(
        {
            "event": "killswitch",
            "tripped": tripped,
            "reason": doc["reason"],
            "control": "RAAI-03",
        },
        state_dir=state_dir,
    )
    return doc


def append_audit(entry: dict[str, Any], state_dir: Path = DEFAULT_STATE_DIR) -> dict[str, Any]:
    state_dir.mkdir(parents=True, exist_ok=True)
    audit_path = state_dir / "audit.jsonl"
    prev_hash = "GENESIS"
    if audit_path.exists():
        lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            prev_hash = json.loads(lines[-1]).get("hash", "GENESIS")

    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "prev_hash": prev_hash,
        **entry,
    }
    raw = json.dumps(record, sort_keys=True, ensure_ascii=False)
    record["hash"] = hashlib.sha256(redact_pii(raw).encode("utf-8")).hexdigest()
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write(redact_pii(json.dumps(record, ensure_ascii=False)) + "\n")
    return record


def verify_audit_chain(state_dir: Path = DEFAULT_STATE_DIR) -> tuple[bool, int]:
    audit_path = state_dir / "audit.jsonl"
    if not audit_path.exists():
        return True, 0
    lines = [ln for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    expected_prev = "GENESIS"
    for ln in lines:
        rec = json.loads(ln)
        if rec.get("prev_hash") != expected_prev:
            return False, len(lines)
        recorded_hash = rec.pop("hash", "")
        computed = hashlib.sha256(json.dumps(rec, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        if recorded_hash != computed:
            return False, len(lines)
        expected_prev = recorded_hash
    return True, len(lines)


def evaluate_tool_call(
    tool: str,
    args_obj: dict[str, Any],
    policy: dict[str, Any],
    *,
    state_dir: Path = DEFAULT_STATE_DIR,
) -> dict[str, Any]:
    ks = get_killswitch(state_dir)
    if ks.get("tripped"):
        res = {
            "tool": tool,
            "decision": "DENY",
            "control": "RAAI-03",
            "reason": f"Emergency kill-switch is TRIPPED: {ks.get('reason')}",
        }
        append_audit({"event": "tool_eval", **res}, state_dir=state_dir)
        return res

    inj = detect_prompt_injection(args_obj)
    if inj:
        res = {
            "tool": tool,
            "decision": "DENY",
            "control": "MRM-02",
            "reason": f"Prompt-injection pattern blocked: {inj}",
        }
        append_audit({"event": "tool_eval", **res}, state_dir=state_dir)
        return res

    rule = policy.get("rules", {}).get(tool)
    if not rule:
        res = {
            "tool": tool,
            "decision": policy.get("default_decision", "DENY"),
            "control": "RAAI-01",
            "reason": f"Tool '{tool}' not in allowlist (fail-closed least privilege).",
        }
        append_audit({"event": "tool_eval", **res}, state_dir=state_dir)
        return res

    decision = rule["decision"]
    control = rule.get("control", "RAAI-01")
    reason = f"Matched {policy.get('policy_id')} rule ({decision})."

    if "max_auto_inr" in rule and "amount_inr" in args_obj:
        amt = float(args_obj["amount_inr"])
        if amt <= float(rule["max_auto_inr"]):
            decision = "ALLOW"
            reason = f"Amount INR {amt:,.0f} within auto-approve threshold (<= {rule['max_auto_inr']})."
        else:
            decision = "ASK"
            reason = f"Amount INR {amt:,.0f} exceeds auto-approve threshold ({rule['max_auto_inr']}); HITL approval required."

    res = {"tool": tool, "decision": decision, "control": control, "reason": reason}
    append_audit({"event": "tool_eval", **res}, state_dir=state_dir)
    return res


def build_audit_report(state_dir: Path = DEFAULT_STATE_DIR, framework: str = "ALL") -> dict[str, Any]:
    controls = json.loads((ROOT / "data" / "raai_controls.json").read_text(encoding="utf-8"))
    inventory = json.loads((ROOT / "data" / "model_inventory.json").read_text(encoding="utf-8"))
    ks = get_killswitch(state_dir)
    chain_ok, total_events = verify_audit_chain(state_dir)
    matched_controls = (
        controls["controls"]
        if framework == "ALL"
        else [c for c in controls["controls"] if framework.upper() in c["framework"].upper()]
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "framework_filter": framework,
        "frameworks": [f["id"] for f in controls["frameworks"]],
        "controls_count": len(matched_controls),
        "controls": [c["control_id"] for c in matched_controls],
        "models_registered": len(inventory["models"]),
        "killswitch_tripped": ks["tripped"],
        "audit_chain_valid": chain_ok,
        "audit_events_count": total_events,
    }


DEFAULT_REMOTE_BASE = "https://raw.githubusercontent.com/hemant2ai/tripwire/main"


def pull_remote_policies(
    base_url: str = DEFAULT_REMOTE_BASE,
    *,
    target_root: Path = ROOT,
    opener: Any = urllib.request.urlopen,
) -> dict[str, Any]:
    """Fetch latest controls and policy presets from upstream without updating engine code."""
    files = [
        "data/raai_controls.json",
        "policies/nbfc_lending_strict.json",
        "policies/sebi_advisory_readonly.json",
        "policies/eu_ai_act_high_risk.json",
        "policies/global_agent_baseline.json",
    ]
    updated: list[str] = []
    for rel in files:
        url = base_url.rstrip("/") + "/" + rel
        with opener(url, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
        json.loads(raw)  # fail closed if invalid JSON
        dest = target_root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(raw, encoding="utf-8")
        updated.append(rel)
    return {"updated": updated, "synced_at": datetime.now(timezone.utc).isoformat()}


def main() -> None:
    parser = argparse.ArgumentParser(description="tripwire — RBI RAAI 2026 & MRM Agent Policy Gate & Kill-Switch")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("evaluate", help="Evaluate an agent tool call against a policy preset")
    p_eval.add_argument("--tool", required=True)
    p_eval.add_argument("--args", default="{}")
    p_eval.add_argument("--policy", type=Path, default=ROOT / "policies" / "nbfc_lending_strict.json")

    p_ks = sub.add_parser("killswitch", help="Trip, reset, or inspect the emergency kill-switch")
    grp = p_ks.add_mutually_exclusive_group(required=True)
    grp.add_argument("--trip", action="store_true")
    grp.add_argument("--reset", action="store_true")
    grp.add_argument("--status", action="store_true")
    p_ks.add_argument("--reason", default="")

    p_rep = sub.add_parser("audit-report", help="Generate global compliance summary JSON")
    p_rep.add_argument("--framework", default="ALL", help="Filter by framework (ALL, RBI-RAAI-2026, EU-AI-ACT, NIST-AI-RMF, OWASP-LLM)")

    p_pull = sub.add_parser("pull-policies", help="Sync latest controls and policy presets from remote manifest")
    p_pull.add_argument("--base-url", default=DEFAULT_REMOTE_BASE)

    args = parser.parse_args()
    if args.cmd == "evaluate":
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
        res = evaluate_tool_call(args.tool, json.loads(args.args), policy)
        print(json.dumps(res, indent=2))
        if res["decision"] == "DENY":
            sys.exit(1)
    elif args.cmd == "killswitch":
        if args.status:
            print(json.dumps(get_killswitch(), indent=2))
        else:
            print(json.dumps(set_killswitch(args.trip, args.reason), indent=2))
    elif args.cmd == "audit-report":
        print(json.dumps(build_audit_report(framework=args.framework), indent=2))
    elif args.cmd == "pull-policies":
        print(json.dumps(pull_remote_policies(args.base_url), indent=2))


if __name__ == "__main__":
    main()
