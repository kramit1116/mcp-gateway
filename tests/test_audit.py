"""M5: the verifier must notice every kind of tampering the design promises to detect."""

import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcpgw.audit import AuditError, AuditLog, load_or_create_key, verify


def make(tmp_path: Path, n: int = 12, every: int = 5) -> tuple[Path, Ed25519PrivateKey]:
    db, key = tmp_path / "audit.db", load_or_create_key(tmp_path / "audit.key")
    log = AuditLog(db, key, checkpoint_every=every)
    for i in range(n):
        log.append("decision", {"tool": "echo__echo", "n": i})
    log.close()
    return db, key


def raw(db: Path, sql: str, *args) -> None:  # type: ignore[no-untyped-def]
    con = sqlite3.connect(db)
    con.execute(sql, args)
    con.commit()
    con.close()


def test_untouched_log_verifies_and_checkpoints_are_written(tmp_path: Path) -> None:
    db, key = make(tmp_path)
    report = verify(db, key.public_key())
    assert report.ok and report.entries == 12
    assert sqlite3.connect(db).execute("SELECT seq FROM checkpoint ORDER BY seq").fetchall() == [(5,), (10,)]


def test_edited_entry_is_detected(tmp_path: Path) -> None:
    db, key = make(tmp_path)
    raw(db, "UPDATE audit SET body=? WHERE seq=3", '{"n":3,"tool":"echo__echo","decision":"edited"}')
    report = verify(db, key.public_key())
    assert not report.ok and any("entry 3: content" in p for p in report.problems)


def test_deleted_entry_is_detected(tmp_path: Path) -> None:
    db, key = make(tmp_path)
    raw(db, "DELETE FROM audit WHERE seq=4")
    report = verify(db, key.public_key())
    assert not report.ok and any("missing or reordered" in p for p in report.problems)


def test_reordered_entries_are_detected(tmp_path: Path) -> None:
    db, key = make(tmp_path)
    raw(db, "UPDATE audit SET seq=100 WHERE seq=2")
    raw(db, "UPDATE audit SET seq=2 WHERE seq=3")
    raw(db, "UPDATE audit SET seq=3 WHERE seq=100")
    assert not verify(db, key.public_key()).ok


def test_rewriting_the_whole_chain_still_fails_because_checkpoints_are_signed(tmp_path: Path) -> None:
    db, key = make(tmp_path)
    # an attacker recomputes every hash after editing entry 3, but cannot sign a new checkpoint
    from mcpgw.audit import GENESIS, entry_hash

    con = sqlite3.connect(db)
    prev = GENESIS
    for seq, ts, kind, body in con.execute("SELECT seq, ts, kind, body FROM audit ORDER BY seq").fetchall():
        if seq == 3:
            body = '{"forged":true}'
        import json

        h = entry_hash(prev, ts, kind, json.loads(body))
        con.execute("UPDATE audit SET body=?, prev=?, hash=? WHERE seq=?", (body, prev, h, seq))
        prev = h
    con.commit()
    report = verify(db, key.public_key())
    assert not report.ok and any("no longer matches what was signed" in p for p in report.problems)


def test_wrong_key_means_every_checkpoint_fails(tmp_path: Path) -> None:
    db, _ = make(tmp_path)
    assert not verify(db, Ed25519PrivateKey.generate().public_key()).ok


def test_truncation_is_caught_only_against_an_exported_checkpoint(tmp_path: Path) -> None:
    db, key = make(tmp_path, n=12, every=5)
    log = AuditLog(db, key, checkpoint_every=5)
    exported = log.checkpoint_now()  # seq 12, kept off the host
    log.close()
    raw(db, "DELETE FROM audit WHERE seq > 11")  # cut the tail after the last automatic checkpoint (10)
    raw(db, "DELETE FROM checkpoint WHERE seq = 12")
    assert verify(db, key.public_key()).ok  # the log alone cannot know: this is the documented limit
    report = verify(db, key.public_key(), expected=exported)
    assert not report.ok and any("tail was cut off" in p for p in report.problems)


def test_an_unwritable_log_raises_audit_error(tmp_path: Path) -> None:
    key = load_or_create_key(tmp_path / "k")
    log = AuditLog(tmp_path / "a.db", key)
    log.close()
    with pytest.raises(AuditError):
        log.append("decision", {})
    log2 = AuditLog(tmp_path / "b.db", key)
    with pytest.raises(AuditError):
        log2.append("decision", {"bad": {1, 2}})  # not JSON: refused, not half written
    assert log2.entries() == []
    log2.close()


def test_chain_continues_across_restarts(tmp_path: Path) -> None:
    db, key = make(tmp_path, n=3)
    log = AuditLog(db, key)
    log.append("decision", {"after": "restart"})
    log.close()
    assert verify(db, key.public_key()).ok and verify(db, key.public_key()).entries == 4


def _rewrite_chain(db: Path, edit_seq: int, body: str) -> None:
    import json

    from mcpgw.audit import GENESIS, entry_hash

    con = sqlite3.connect(db)
    prev = GENESIS
    for seq, ts, kind, b in con.execute("SELECT seq, ts, kind, body FROM audit ORDER BY seq").fetchall():
        if seq >= edit_seq:
            b = body if seq == edit_seq else b
            h = entry_hash(prev, ts, kind, json.loads(b))
            con.execute("UPDATE audit SET body=?, prev=?, hash=? WHERE seq=?", (b, prev, h, seq))
            prev = h
        else:
            prev = con.execute("SELECT hash FROM audit WHERE seq=?", (seq,)).fetchone()[0]
    con.commit()
    con.close()


def test_rewriting_early_entry_and_deleting_checkpoints_is_detected(tmp_path: Path) -> None:
    db, key = make(tmp_path, n=25, every=10)
    _rewrite_chain(db, 3, '{"user":"mallory"}')
    raw(db, "DELETE FROM checkpoint")
    report = verify(db, key.public_key())
    assert not report.ok and any("entry 3" in p and "signature" in p for p in report.problems)


def test_rewriting_entries_after_the_last_checkpoint_is_detected(tmp_path: Path) -> None:
    db, key = make(tmp_path, n=25, every=10)  # last checkpoint at 20; 21-25 were never covered by one
    _rewrite_chain(db, 22, '{"forged":true}')
    report = verify(db, key.public_key())
    assert not report.ok and any("entry 22" in p for p in report.problems)


def test_export_checkpoint_round_trip(tmp_path: Path) -> None:
    from mcpgw.audit import export_checkpoint

    db, key = make(tmp_path, n=7, every=5)
    c = export_checkpoint(db)
    assert c["seq"] == 7
    raw(db, "DELETE FROM audit WHERE seq > 5")
    report = verify(db, key.public_key(), expected=(c["seq"], c["hash"], c["sig"]))
    assert not report.ok and any("cut off" in p for p in report.problems)
