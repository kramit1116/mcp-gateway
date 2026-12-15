"""M3: table-driven tests, one row per condition and per combination rule."""

from typing import Any

import pytest
import pytest as _pytest

from mcpgw.policy.engine import Call, Condition
from mcpgw.policy.engine import Call as _Call
from mcpgw.policy.engine import Condition as _Cond
from mcpgw.policy.engine import Policy as _Policy
from mcpgw.policy.engine import Rule as _Rule
from mcpgw.policy.loader import parse


def call(tool: str = "files__read_file", user: str = "alice", agent: str = "a1", **arguments: Any) -> Call:
    return Call(user=user, agent=agent, tool=tool, arguments=arguments)


@pytest.mark.parametrize(
    ("op", "value", "args", "expected"),
    [
        ("equals", "x", {"v": "x"}, True),
        ("equals", "x", {"v": "y"}, False),
        ("equals", 1, {"v": True}, False),  # booleans are not integers
        ("in", ["a", "b"], {"v": "b"}, True),
        ("in", ["a", "b"], {"v": "c"}, False),
        ("regex", r"[a-z]+@example\.test", {"v": "bob@example.test"}, True),
        ("regex", r"[a-z]+@example\.test", {"v": "bob@example.test.evil"}, False),  # fullmatch, not search
        ("regex", r"[a-z]+", {"v": "ａｂｃ"}, True),  # NFKC first
        ("min", 1, {"v": 1}, True),
        ("max", 10, {"v": 11}, False),
        ("max", 10, {"v": True}, False),  # booleans are not numbers
        ("max", 10, {"v": "5"}, False),  # strings are not numbers
        ("max_length", 3, {"v": "abc"}, True),
        ("max_length", 3, {"v": "abcd"}, False),
        ("max_length", 3, {"v": 5}, False),
        ("path_under", "/srv/f", {"v": "/srv/f/a"}, True),
        ("path_under", "/srv/f", {"v": "/srv/f/../x"}, False),
        ("path_under", ["/a", "/b"], {"v": "/b/c"}, True),
        ("path_under", "/srv/f", {"v": "/srv/f\x00/a"}, False),  # suspicious means no match
        ("url_host_in", ["ok.test"], {"v": "https://ok.test/p"}, True),
        ("url_host_in", ["ok.test"], {"v": "https://ok.test@evil.test/"}, False),
        ("url_host_in", ["ok.test"], {"v": "https://evil.test/ok.test"}, False),
        ("url_host_in", ["*.ok.test"], {"v": "https://a.ok.test/"}, True),
        ("url_host_in", ["ok.test"], {"v": "not a url"}, False),
        ("not_url_userinfo", True, {"v": "http://a@b.test"}, False),
        ("present", True, {"v": None}, True),
        ("present", True, {}, False),
        ("present", False, {}, True),
        ("equals", "x", {}, False),  # missing argument: the condition does not hold
        ("equals", "x", {"v": {"nested": 1}}, False),
    ],
)
def test_condition(op: str, value: Any, args: dict[str, Any], expected: bool) -> None:
    assert Condition("v", op, value).holds(args) is expected


def test_dotted_paths_reach_into_objects_and_lists() -> None:
    c = Condition("opts.0.to", "equals", "a@b.test")
    assert c.holds({"opts": [{"to": "a@b.test"}]})
    assert not c.holds({"opts": [{"to": "x"}]})
    assert not c.holds({"opts": []})
    assert not c.holds({"opts": {"0": {"to": "a@b.test"}}} | {"opts": "str"})


def test_unknown_operation_and_bad_regex_fail_at_load_time() -> None:
    with pytest.raises(ValueError):
        Condition("a", "contains", "x")
    with pytest.raises(ValueError):
        Condition("a", "regex", "(")


POLICY = parse(
    {
        "rules": [
            {
                "id": "read",
                "effect": "allow",
                "tools": ["files__read_file"],
                "when": [{"arg": "path", "path_under": "/srv"}],
            },
            {"id": "write-needs-approval", "effect": "approve", "tools": ["files__write_*"]},
            {"id": "write-allow", "effect": "allow", "tools": ["files__write_*"]},
            {
                "id": "never-etc",
                "effect": "deny",
                "tools": ["files__*"],
                "when": [{"arg": "path", "path_under": "/srv/secret"}],
            },
            {"id": "bob-only", "effect": "allow", "users": ["bob"], "tools": ["tickets__*"]},
            {"id": "bot-agent", "effect": "allow", "agents": ["bot-*"], "tools": ["echo__*"]},
        ],
        "modes": [{"agent": "trial-*", "mode": "dry-run"}],
    }
)


def test_default_is_deny() -> None:
    d = POLICY.decide(call("mail__send_mail", to="x"))
    assert d.effect == "deny" and d.rule_id is None and not d.runs


def test_allow_needs_every_condition() -> None:
    assert POLICY.decide(call(path="/srv/a")).runs
    assert POLICY.decide(call(path="/etc/passwd")).effect == "deny"
    assert POLICY.decide(call(path="/srv/../etc")).effect == "deny"
    assert POLICY.decide(call()).effect == "deny"  # argument missing


def test_deny_beats_approve_beats_allow() -> None:
    assert POLICY.decide(call("files__write_file", path="/srv/a")).effect == "approve"
    d = POLICY.decide(call("files__read_file", path="/srv/secret/k"))
    assert d.effect == "deny" and d.rule_id == "never-etc" and "read" in d.matched


def test_user_and_agent_globs() -> None:
    assert POLICY.decide(call("tickets__list", user="bob")).runs
    assert POLICY.decide(call("tickets__list", user="alice")).effect == "deny"
    assert POLICY.decide(call("echo__echo", agent="bot-7")).runs
    assert POLICY.decide(call("echo__echo", agent="human")).effect == "deny"


def test_dry_run_decides_but_does_not_run() -> None:
    p = parse({"rules": [{"id": "all", "effect": "allow"}], "modes": [{"agent": "trial-*", "mode": "dry-run"}]})
    d = p.decide(call(agent="trial-1"))
    assert d.effect == "allow" and d.mode == "dry-run" and not d.runs
    assert p.decide(call(agent="prod")).runs
    assert not p.decide(call(agent="prod"), force_dry_run=True).runs  # a request can ask for stricter, never looser


@pytest.mark.parametrize(
    "bad",
    [
        {"rules": [{"id": "a", "effect": "maybe"}]},
        {"rules": [{"id": "a", "effect": "allow"}, {"id": "a", "effect": "deny"}]},
        {"rules": [{"id": "a", "effect": "allow", "tool": ["x"]}]},
        {"rules": [{"id": "a", "effect": "allow", "when": [{"arg": "x"}]}]},
        {"rules": [{"id": "a", "effect": "allow", "when": [{"arg": "x", "equals": 1, "in": [1]}]}]},
        {"modes": [{"agent": "a", "mode": "shadow"}]},
    ],
)
def test_loader_rejects_mistakes(bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        parse(bad)


def test_limits_section_is_parsed_and_checked() -> None:
    from mcpgw.policy.loader import parse_limits

    lim = parse_limits(
        {
            "rate_limits": [{"scope": "user", "per_second": 2, "tools": "mail__*"}],
            "budgets": [{"tools": ["mail__*"], "calls_per_day": 5}],
        }
    )
    assert lim.rate_limits[0].burst == 2 and lim.rate_limits[0].tools == ("mail__*",)
    assert lim.budgets[0].calls_per_day == 5
    with pytest.raises(ValueError):
        parse_limits({"rate_limits": [{"scope": "planet", "per_second": 1}]})


# Finding 3: restricting rules must not be escaped by values the normaliser rejects.


@_pytest.mark.parametrize(
    "url",
    [
        "https://evil.test/x",
        "https://evil.test/a\\b",
        "https://evil.test:99999/x",
        5,
        "https://a@evil.test/",
        "https://good.test@evil.test/",
        "https://evil%2etest/x",
        "https://evil%2Etest/x",
    ],
)
def test_block_list_still_denies_strange_urls(url: object) -> None:
    policy = _Policy(
        rules=(
            _Rule("allow-fetch", "allow", tools=("fetch__fetch_url",)),
            _Rule("block", "deny", tools=("fetch__fetch_url",), when=(_Cond("url", "url_host_in", ["evil.test"]),)),
        )
    )
    assert policy.decide(_Call("u", "a", "fetch__fetch_url", {"url": url})).effect == "deny"


def test_path_deny_survives_over_encoded_paths() -> None:
    policy = _Policy(
        rules=(
            _Rule("allow", "allow", tools=("files__read_file",)),
            _Rule("deny", "deny", tools=("files__read_file",), when=(_Cond("path", "path_under", "/srv/secret"),)),
        )
    )
    d = policy.decide(_Call("u", "a", "files__read_file", {"path": "/srv/secret/key%2525252e"}))
    assert d.effect == "deny"


def test_deny_regex_matches_across_newlines() -> None:
    policy = _Policy(rules=(_Rule("d", "deny", when=(_Cond("to", "regex", r"[^@]+@(?!corp\.test$).*"),)),))
    assert policy.decide(_Call("u", "a", "mail__send", {"to": "x@corp.test\ny@evil.test"})).effect == "deny"


def test_allow_rule_does_not_match_strange_values() -> None:
    policy = _Policy(rules=(_Rule("a", "allow", when=(_Cond("url", "url_host_in", ["ok.test"]),)),))
    assert policy.decide(_Call("u", "a", "t", {"url": "https://ok.test:99999/"})).effect == "deny"
