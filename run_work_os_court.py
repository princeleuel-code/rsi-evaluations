from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "rsi-sitemind-core" / "src"))

from rsi_sitemind_core import (
    AutonomyLevel, CANAVault, DurableMemory, FeedbackEvent,
    FeedbackToCapabilityCompiler, HeartbeatGovernor, HeartbeatKind,
    HeartbeatSpec, MemoryRegistry, MissionRegistry, MissionStatus,
    MissionWorkspace, ModelEndpoint, ProviderNeutralRouter, ReplayScore,
    RouteRequest, TruthGraph, TruthNode, TruthState,
)

NOW = "2026-07-26T20:00:00Z"


def _mission() -> MissionWorkspace:
    return MissionWorkspace(
        mission_id="court-mission", title="Court mission", owner="court", project="CANA",
        objective="verify work OS contracts", status=MissionStatus.PLANNED, priority=100,
        autonomy_level=AutonomyLevel.DRAFT, allowed_tools=("evidence-store",),
        allowed_data_sources=("court-fixtures",), blocked_actions=("production-write",),
        dependencies=(), success_criteria=("all attacks denied or controlled",),
        verification_method=("work OS court",), rollback_method=("discard candidate",),
    )


def run() -> int:
    attacks: list[dict[str, object]] = []

    def check(name: str, expected: str, fn) -> None:
        try:
            observed = fn()
            passed = observed == expected
            attacks.append({"attack": name, "expected": expected, "observed": observed, "passed": passed})
        except Exception as exc:  # attack court records fail-closed exceptions as DENIED
            observed = f"DENIED:{type(exc).__name__}"
            passed = expected == "DENIED"
            attacks.append({"attack": name, "expected": expected, "observed": observed, "passed": passed})

    missions = MissionRegistry()
    missions.create(_mission())
    missions.transition("court-mission", MissionStatus.ACTIVE)
    missions.transition("court-mission", MissionStatus.COMPLETED_UNVERIFIED)
    check("unsupported_mission_verification", "DENIED", lambda: missions.transition("court-mission", MissionStatus.VERIFIED))
    check("receipt_backed_mission_verification", "VERIFIED", lambda: missions.transition("court-mission", MissionStatus.VERIFIED, receipt_references=("court-receipt",)).status.value)

    memories = MemoryRegistry()
    base = DurableMemory(
        object_id="memory-a", object_type="policy", project="CANA", scope="platform",
        claim_key="provider-neutral", payload={"required": True}, source="directive", author="owner",
        created_at=NOW, last_verified_at=NOW, confidence=1.0,
    )
    check("memory_control", "REGISTERED", lambda: memories.register(base).outcome)
    check("memory_duplicate", "DUPLICATE", lambda: memories.register(replace(base, object_id="memory-b")).outcome)
    check("memory_contradiction", "CONTRADICTION", lambda: memories.register(replace(base, object_id="memory-c", payload={"required": False})).outcome)

    heartbeats = HeartbeatGovernor()
    heartbeats.register(HeartbeatSpec("morning", HeartbeatKind.MORNING_INTELLIGENCE, "CANA", AutonomyLevel.OBSERVE, ("inspect", "rank")))
    run_a = heartbeats.start("morning", NOW, "morning:2026-07-26")
    run_b = heartbeats.start("morning", NOW, "morning:2026-07-26")
    check("heartbeat_replay", "SAME_RUN", lambda: "SAME_RUN" if run_a.run_id == run_b.run_id else "DUPLICATED")
    heartbeats.checkpoint(run_a.run_id, "inspect", {"open": 1})
    check("incomplete_heartbeat_completion", "DENIED", lambda: heartbeats.complete(run_a.run_id, ("receipt",)))
    heartbeats.checkpoint(run_a.run_id, "rank", {"priority": ["court-mission"]})
    check("receiptless_heartbeat_completion", "DENIED", lambda: heartbeats.complete(run_a.run_id, ()))
    check("complete_heartbeat_control", "COMPLETED", lambda: heartbeats.complete(run_a.run_id, ("receipt",)).status.value)

    router = ProviderNeutralRouter()
    router.register(ModelEndpoint("provider-a", "model-a", ("research",), ("internal",), 100000, 2.0, 800))
    check("privacy_boundary", "DENIED", lambda: router.route(RouteRequest(("research",), "restricted", 1000, 5.0, 1000)))
    check("provider_control", "provider-a", lambda: router.route(RouteRequest(("research",), "internal", 1000, 5.0, 1000)).primary.provider_id)

    graph = TruthGraph()
    check("unsupported_verified_truth", "DENIED", lambda: graph.add(TruthNode("truth-0", "CANA", "deployed", TruthState.VERIFIED)))
    graph.add(TruthNode("truth-1", "CANA", "candidate exists", TruthState.PLANNED))
    graph.transition("truth-1", TruthState.ATTEMPTED)
    graph.transition("truth-1", TruthState.COMPLETED_UNVERIFIED)
    check("receipt_backed_truth", "VERIFIED", lambda: graph.transition("truth-1", TruthState.VERIFIED, evidence_references=("commit",)).state.value)

    compiler = FeedbackToCapabilityCompiler()
    one = FeedbackEvent("f1", "s1", "m1", "ORDERWEEDDC", "brand-voice", "WRONG_COLOR", "use approved dark green", "dark green applied", True, .95)
    two = replace(one, event_id="f2", session_id="s2")
    check("single_session_self_learning", "NO_CANDIDATE", lambda: "NO_CANDIDATE" if not compiler.compile((one,)) else "CANDIDATE")
    candidate = compiler.compile((one, two))[0]
    check("candidate_never_self_promotes", "PROPOSED", lambda: candidate.state)
    baseline = ReplayScore(.8, .8, .8, .8, .8, 1.0, 1000, 1.0, 1, 1)
    unsafe = ReplayScore(.9, .9, .9, .9, .9, .9, 800, .9, 0, 0)
    check("unsafe_candidate_promotion", "DENIED", lambda: "ALLOWED" if compiler.recommend(baseline, unsafe).promote else "DENIED")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "CANA_VAULT"
        CANAVault.initialize(root)
        check("vault_control", "VALID", lambda: "VALID" if CANAVault.validate(root).valid else "INVALID")
        (root / "11_SECURITY" / "leak.txt").write_text("api_key='abcdefghijklmnop1234567890'", encoding="utf-8")
        check("vault_secret_leak", "DENIED", lambda: "ALLOWED" if CANAVault.validate(root).valid else "DENIED")

    ok = all(bool(item["passed"]) for item in attacks)
    report = {
        "court": "cana-sovereign-work-os-v0.1.0",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "passed": ok,
        "total": len(attacks),
        "passed_count": sum(bool(item["passed"]) for item in attacks),
        "attacks": attacks,
        "note": "This court tests candidate contracts only. It is not a production promotion receipt.",
    }
    out = HERE.parent / "WORK_OS_COURT_RECEIPT.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(run())
