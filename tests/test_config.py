import pytest

from mcpgw.config import parse_upstreams


def test_parses_command_and_url_upstreams_and_expands_environment() -> None:
    cfgs = parse_upstreams(
        {
            "upstreams": [
                {"name": "a", "command": "python", "args": ["-m", "x"], "env": {"K": "${SECRET}"}},
                {"name": "b", "url": "http://h/mcp", "headers": {"Authorization": "Bearer ${SECRET}"}},
            ]
        },
        env={"SECRET": "s3"},
    )
    assert cfgs[0].args == ("-m", "x") and cfgs[0].env == {"K": "s3"}
    assert cfgs[1].headers == {"Authorization": "Bearer s3"}


def test_missing_variable_and_unknown_keys_are_errors() -> None:
    with pytest.raises(ValueError, match="SECRET"):
        parse_upstreams({"upstreams": [{"name": "a", "url": "u", "headers": {"A": "${SECRET}"}}]}, env={})
    with pytest.raises(ValueError, match="unknown keys"):
        parse_upstreams({"upstreams": [{"name": "a", "url": "u", "tokn": "x"}]}, env={})


def test_empty_file_means_no_upstreams() -> None:
    assert parse_upstreams({}, env={}) == []


def test_credential_reference_reads_the_encrypted_store(tmp_path) -> None:  # type: ignore[no-untyped-def]
    from mcpgw.credentials import CredentialStore, new_key

    store = CredentialStore(tmp_path / "c.json", new_key())
    store.put("mail", {"Authorization": "Bearer M"})
    cfg = parse_upstreams({"upstreams": [{"name": "mail", "url": "u", "credential": "mail"}]}, env={}, store=store)
    assert cfg[0].headers == {"Authorization": "Bearer M"}
    with pytest.raises(ValueError, match="no store"):
        parse_upstreams({"upstreams": [{"name": "mail", "url": "u", "credential": "mail"}]}, env={})
