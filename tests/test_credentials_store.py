import json
from pathlib import Path

import pytest

from mcpgw.credentials import CredentialError, CredentialStore, new_key


def test_round_trip_and_nothing_readable_on_disk(tmp_path: Path) -> None:
    key = new_key()
    store = CredentialStore(tmp_path / "c.json", key)
    store.put("tickets", {"Authorization": "Bearer SUPERSECRET"})
    assert "SUPERSECRET" not in (tmp_path / "c.json").read_text()
    assert CredentialStore(tmp_path / "c.json", key).get("tickets") == {"Authorization": "Bearer SUPERSECRET"}
    assert oct((tmp_path / "c.json").stat().st_mode & 0o777) == "0o600"


def test_wrong_key_and_moved_ciphertext_fail(tmp_path: Path) -> None:
    key = new_key()
    store = CredentialStore(tmp_path / "c.json", key)
    store.put("a", {"K": "1"})
    with pytest.raises(CredentialError):
        CredentialStore(tmp_path / "c.json", new_key()).get("a")
    data = json.loads((tmp_path / "c.json").read_text())
    data["b"] = data["a"]  # someone with file access copies a's secret under b's name
    (tmp_path / "c.json").write_text(json.dumps(data))
    with pytest.raises(CredentialError):
        CredentialStore(tmp_path / "c.json", key).get("b")


def test_missing_entry_and_bad_key(tmp_path: Path) -> None:
    with pytest.raises(CredentialError):
        CredentialStore(tmp_path / "c.json", new_key()).get("nope")
    with pytest.raises(CredentialError):
        CredentialStore(tmp_path / "c.json", "c2hvcnQ=")
