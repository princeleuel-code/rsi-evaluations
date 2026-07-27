from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "rsi-sitemind-core" / "src"))

from rsi_sitemind_core import AutonomyLevel, HeartbeatGovernor, HeartbeatKind, HeartbeatSpec, ReadOnlyShadowHeartbeatRunner, ShadowSource
from rsi_sitemind_core.canonical import sha256_hex


def run() -> int:
    governor = HeartbeatGovernor()
    specs = (
        HeartbeatSpec("morning-intelligence", HeartbeatKind.MORNING_INTELLIGENCE, "CANA", AutonomyLevel.OBSERVE, ("inspect", "classify", "rank")),
        HeartbeatSpec("midday-reconciliation", HeartbeatKind.MIDDAY_EXECUTION, "CANA", AutonomyLevel.OBSERVE, ("compare", "detect-blockers", "draft-actions")),
        HeartbeatSpec("evening-verification", HeartbeatKind.EVENING_VERIFICATION, "CANA", AutonomyLevel.OBSERVE, ("reconcile", "verify-receipts", "queue-next")),
        HeartbeatSpec("launch-gate-watch", HeartbeatKind.CONDITION_WATCH, "CANA", AutonomyLevel.OBSERVE, ("inspect-gate", "report"), condition="launch gate changes from CLOSED"),
    )
    for spec in specs: governor.register(spec)
    runner = ReadOnlyShadowHeartbeatRunner(governor)
    receipts = []
    for day in (27, 28, 29):
        for index, spec in enumerate(specs):
            hour = (9, 13, 17, 19)[index]
            window = f"2026-07-{day:02d}T{hour:02d}:00:00Z"
            snapshot = {"launch_gate": "CLOSED", "remaining_gates": ["remote-ci", "live-shadow", "signed-anchor", "canonical-project-inputs"], "cycle": day - 26}
            sources = (ShadowSource("candidate-state", 60 * (day - 26), sha256_hex(snapshot)), ShadowSource("promotion-checklist", 60 * (day - 26), sha256_hex({"issue": 2, "cycle": day - 26})))
            receipts.append(asdict(runner.run(spec, scheduled_window=window, sources=sources, snapshot=snapshot, findings=("launch gate remains closed",), missing_evidence=("external transparency anchor", "live source shadow evidence"), suggested_actions=("keep draft PRs unmerged",), simulate_interruption=(day == 28 and spec.heartbeat_id == "midday-reconciliation"))))
    replay = runner.run(specs[0], scheduled_window="2026-07-27T09:00:00Z", sources=(ShadowSource("candidate-state", 60, sha256_hex({"replay": True})),), snapshot={"replay": True})
    report = {"mode": "READ_ONLY_FIXTURE_SHADOW_REHEARSAL", "production_sources_connected": False, "external_writes": 0, "cycles": 3, "heartbeats_per_cycle": 4, "total_runs": len(receipts), "idempotency_replay_returned_existing_run": replay.receipt_id == receipts[0]["receipt_id"], "all_observe_only": all(item["autonomy_level"] == 0 and not item["write_actions"] for item in receipts), "all_completed": all(item["status"] == "COMPLETED" for item in receipts), "receipts": receipts, "limitations": ["Deterministic fixture rehearsal, not a live multi-day operational shadow.", "No production communication, analytics, provider, or ORDERWEEDDC source was connected."]}
    (HERE.parent / "SHADOW_HEARTBEAT_REHEARSAL_RECEIPT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["all_observe_only"] and report["all_completed"] and report["idempotency_replay_returned_existing_run"] else 1


if __name__ == "__main__": raise SystemExit(run())
