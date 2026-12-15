"""M7: every attack scenario ends as documented, and ordinary calls are not blocked."""

from mcpgw.attacks.suite import SCENARIOS, benign, run_all


async def test_every_scenario_ends_as_expected_and_benign_calls_pass() -> None:
    report = await run_all()
    wrong = [s["id"] for s in report["scenarios"] if not s["as_expected"]]
    assert wrong == []
    assert len(report["scenarios"]) == len(SCENARIOS) >= 14
    assert set(report["not_stopped_documented"]) == {"injection-text-passes", "exfil-allowed-channel"}
    assert report["benign"]["blocked"] == 0


async def test_benign_workload_has_enough_variety() -> None:
    b = await benign()
    assert b["calls"] == 100 and b["calls_with_redactions"] == 0
