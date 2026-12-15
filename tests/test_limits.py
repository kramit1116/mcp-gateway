from mcpgw.limits import Budget, Limiter, RateLimit


class Clock:
    def __init__(self) -> None:
        self.t = 1_800_000_000.0

    def __call__(self) -> float:
        return self.t


def test_token_bucket_allows_a_burst_then_refills() -> None:
    clock = Clock()
    lim = Limiter(rate_limits=(RateLimit("user", per_second=1, burst=3),), clock=clock)
    assert [lim.check("a", "x", "t").ok for _ in range(4)] == [True, True, True, False]
    v = lim.check("a", "x", "t")
    assert not v.ok and 0 < v.retry_after <= 1
    clock.t += 1
    assert lim.check("a", "x", "t").ok and not lim.check("a", "x", "t").ok
    assert lim.hits == 3


def test_scopes_are_independent() -> None:
    lim = Limiter(rate_limits=(RateLimit("user", 0.001, 1),), clock=Clock())
    assert lim.check("a", "x", "t").ok
    assert not lim.check("a", "other-agent", "t").ok  # same user, other agent: shares the user's bucket
    assert lim.check("b", "x", "t").ok  # another user has its own
    tool = Limiter(rate_limits=(RateLimit("tool", 0.001, 1, tools=("mail__*",)),), clock=Clock())
    assert tool.check("a", "x", "mail__send").ok and not tool.check("b", "x", "mail__send").ok
    assert tool.check("a", "x", "echo__echo").ok  # tools outside the pattern are not limited


def test_daily_budget_resets_the_next_day_and_a_refused_call_charges_nothing() -> None:
    clock = Clock()
    lim = Limiter(budgets=(Budget(("mail__*",), calls_per_day=2),), clock=clock)
    assert lim.check("a", "x", "mail__send").ok and lim.check("a", "x", "mail__send").ok
    v = lim.check("a", "x", "mail__send")
    assert not v.ok and "budget" in v.reason and v.retry_after > 0
    assert lim.check("b", "x", "mail__send").ok  # per user
    clock.t += 86400
    assert lim.check("a", "x", "mail__send").ok


def test_cost_units_and_all_or_nothing_charging() -> None:
    clock = Clock()
    lim = Limiter(
        rate_limits=(RateLimit("user", 0.001, 100),),
        budgets=(Budget(("fetch__*",), units_per_day=10, cost_per_call=4),),
        clock=clock,
    )
    assert [lim.check("a", "x", "fetch__url").ok for _ in range(3)] == [True, True, False]
    # the refused call must not have used a rate-limit token either
    assert lim._buckets[(0, "a")].tokens == 100 - 2
