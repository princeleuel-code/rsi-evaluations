from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]


def run() -> int:
    registry = json.loads((ROOT / "rsi-skills" / "registry" / "work-os-skills.json").read_text())
    contracts = json.loads((ROOT / "rsi-skills" / "registry" / "implemented-skill-contracts.json").read_text())
    fixtures = json.loads((ROOT / "rsi-skills" / "evaluations" / "skill-routing-fixtures.json").read_text())
    errors = []
    ids = [item["id"] for item in registry["skills"]]
    if len(ids) != len(set(ids)): errors.append("duplicate_registry_id")
    if registry.get("authority") != "proposal-only" or registry.get("production_self_promotion") is not False: errors.append("registry_authority_violation")
    contract_map = {item["skill_id"]: item for item in contracts["contracts"]}
    candidate_ids = {item["id"] for item in registry["skills"] if item["status"] == "candidate"}
    if set(contract_map) != candidate_ids: errors.append(f"candidate_contract_mismatch:{sorted(candidate_ids ^ set(contract_map))}")
    for skill_id, contract in contract_map.items():
        if not re.fullmatch(r"\d+\.\d+\.\d+", contract["version"]): errors.append(f"bad_version:{skill_id}")
        if contract["maximum_autonomy"] > 2: errors.append(f"autonomy_too_high:{skill_id}")
        if not contract["trigger_conditions"] or not contract["non_trigger_conditions"]: errors.append(f"missing_trigger_contract:{skill_id}")
    outcomes = []
    for fixture in fixtures["fixtures"]:
        contract = contract_map[fixture["skill_id"]]
        signals = {s.casefold() for s in fixture["signals"]}; triggers = {s.casefold() for s in contract["trigger_conditions"]}; non_triggers = {s.casefold() for s in contract["non_trigger_conditions"]}
        observed = "DO_NOT_ROUTE" if fixture["project"] not in contract["project_scope"] or non_triggers & signals else "ROUTE" if triggers & signals else "HUMAN_REVIEW"
        passed = observed == fixture["expected"]
        outcomes.append({**fixture, "observed": observed, "passed": passed})
        if not passed: errors.append(f"fixture_failed:{fixture['case_id']}")
    report = {"passed": not errors, "errors": errors, "registry_count": len(ids), "candidate_contract_count": len(contract_map), "fixture_count": len(outcomes), "fixtures": outcomes}
    (HERE.parent / "SKILL_CONTRACT_VALIDATION_RECEIPT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__": raise SystemExit(run())
