import asyncio

import pytest

from mcpgw.approvals import ApprovalStore, args_hash


class Clock:
    t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_hash_ignores_key_order_but_not_values() -> None:
    assert args_hash({"a": 1, "b": [1, 2]}) == args_hash({"b": [1, 2], "a": 1})
    assert args_hash({"a": 1}) != args_hash({"a": "1"})
    assert args_hash({"a": 1}) != args_hash({"a": 1, "extra": None})


def test_approval_is_bound_to_the_exact_call_and_single_use() -> None:
    s = ApprovalStore()
    a = s.request("alice", "ag", "mail__send_mail", {"to": "x@corp.test"}, {})
    assert s.consume("alice", "ag", "mail__send_mail", {"to": "x@corp.test"}) is None  # not approved yet
    s.decide(a.id, True, "admin")
    assert s.consume("alice", "ag", "mail__send_mail", {"to": "y@corp.test"}) is None  # changed argument
    assert s.consume("bob", "ag", "mail__send_mail", {"to": "x@corp.test"}) is None  # other user
    assert s.consume("alice", "other", "mail__send_mail", {"to": "x@corp.test"}) is None  # other agent
    assert s.consume("alice", "ag", "mail__other", {"to": "x@corp.test"}) is None  # other tool
    assert s.consume("alice", "ag", "mail__send_mail", {"to": "x@corp.test"}) is a
    assert s.consume("alice", "ag", "mail__send_mail", {"to": "x@corp.test"}) is None  # used up
    assert a.state == "used"


def test_same_call_asked_twice_shares_one_pending_approval_and_changed_args_get_their_own() -> None:
    s = ApprovalStore()
    one = s.request("u", "a", "t", {"x": 1}, {})
    assert s.request("u", "a", "t", {"x": 1}, {}) is one
    assert s.request("u", "a", "t", {"x": 2}, {}) is not one
    assert len(s.pending()) == 2


def test_denied_and_expired_approvals_do_not_run() -> None:
    clock = Clock()
    s = ApprovalStore(ttl=60, clock=clock)
    d = s.request("u", "a", "t", {"x": 1}, {})
    s.decide(d.id, False, "admin")
    assert s.consume("u", "a", "t", {"x": 1}) is None
    e = s.request("u", "a", "t", {"x": 1}, {})
    assert e is not d  # a denied approval is not reused
    s.decide(e.id, True, "admin")
    clock.t += 61
    assert s.consume("u", "a", "t", {"x": 1}) is None and e.state == "expired"
    with pytest.raises(ValueError):
        s.decide(e.id, True, "admin")  # decisions are final
    with pytest.raises(KeyError):
        s.decide("nope", True, "admin")


async def test_waiting_returns_when_a_person_decides_or_the_time_runs_out() -> None:
    s = ApprovalStore()
    a = s.request("u", "a", "t", {}, {})
    assert await s.wait(a, 0.05) == "pending"
    asyncio.get_running_loop().call_later(0.05, s.decide, a.id, True, "admin")
    assert await s.wait(a, 2) == "approved"
