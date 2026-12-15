"""Tamper-evident audit log: a hash chain with every entry signed, in SQLite.

Entry n stores `hash = SHA-256(prev_hash || canonical JSON of body)`, and the log signs `seq:hash` of every entry with
an Ed25519 key. `verify` requires a valid signature on every entry, so someone who can write the database but does not
hold the key cannot edit, insert or reorder entries, nor recompute the chain: a missing or invalid signature is
reported. What signatures cannot show: removal of the newest entries (the tail), unless a checkpoint exported earlier
is given to `verify`; and anything done by someone who holds the signing key, so keep the key outside `--data-dir`
(`--audit-key`). Say exactly this wherever the guarantee is stated.

SQLite (WAL) instead of Postgres: a single gateway instance has one writer, the file is the whole dependency, and the
guarantee comes from the chain, not the database. `AuditLog` is the interface a Postgres store would implement.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


class AuditError(Exception):
    """The log cannot be written. Callers must refuse the action that was about to be logged."""


def canonical(body: dict[str, Any]) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def entry_hash(prev: str, ts: float, kind: str, body: dict[str, Any]) -> str:
    return hashlib.sha256((prev + canonical({"ts": ts, "kind": kind, "body": body})).encode()).hexdigest()


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        assert isinstance(key, Ed25519PrivateKey)
        return key
    key = Ed25519PrivateKey.generate()
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    path.chmod(0o600)
    return key


def public_pem(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def sign_checkpoint(key: Ed25519PrivateKey, seq: int, digest: str) -> str:
    return base64.b64encode(key.sign(f"{seq}:{digest}".encode())).decode()


@dataclass(frozen=True)
class Entry:
    seq: int
    ts: float
    kind: str
    body: dict[str, Any]
    prev: str
    hash: str


@dataclass(frozen=True)
class Report:
    ok: bool
    entries: int
    problems: tuple[str, ...]

    def __bool__(self) -> bool:
        return self.ok


class AuditLog:
    def __init__(self, path: Path | str, key: Ed25519PrivateKey, *, checkpoint_every: int = 100) -> None:
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,"
            " body TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS checkpoint (seq INTEGER PRIMARY KEY, hash TEXT NOT NULL, sig TEXT NOT NULL)"
        )
        self._db.execute("CREATE TABLE IF NOT EXISTS entry_sig (seq INTEGER PRIMARY KEY, sig TEXT NOT NULL)")
        self._key = key
        self._every = checkpoint_every
        self._lock = threading.Lock()

    def close(self) -> None:
        self._db.close()

    def _tail(self) -> tuple[int, str]:
        row = self._db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        return (row[0], row[1]) if row else (0, GENESIS)

    def append(self, kind: str, body: dict[str, Any]) -> int:
        with self._lock:
            try:
                seq, prev = self._tail()
                ts = time.time()
                digest = entry_hash(prev, ts, kind, body)
                self._db.execute("BEGIN IMMEDIATE")
                self._db.execute(
                    "INSERT INTO audit VALUES (?,?,?,?,?,?)", (seq + 1, ts, kind, canonical(body), prev, digest)
                )
                self._db.execute(
                    "INSERT INTO entry_sig VALUES (?,?)", (seq + 1, sign_checkpoint(self._key, seq + 1, digest))
                )
                if (seq + 1) % self._every == 0:
                    self._db.execute(
                        "INSERT INTO checkpoint VALUES (?,?,?)",
                        (seq + 1, digest, sign_checkpoint(self._key, seq + 1, digest)),
                    )
                self._db.execute("COMMIT")
            except (sqlite3.Error, OSError, TypeError, ValueError) as e:
                try:
                    self._db.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise AuditError(f"audit log not writable: {type(e).__name__}") from e
            return seq + 1

    def checkpoint_now(self) -> tuple[int, str, str]:
        """Sign the current tail. Export the result somewhere the gateway's host cannot rewrite."""
        with self._lock:
            seq, digest = self._tail()
            sig = sign_checkpoint(self._key, seq, digest)
            self._db.execute("INSERT OR REPLACE INTO checkpoint VALUES (?,?,?)", (seq, digest, sig))
            return seq, digest, sig

    def entries(self, since: int = 0, limit: int = 1000) -> list[Entry]:
        rows = self._db.execute(
            "SELECT seq, ts, kind, body, prev, hash FROM audit WHERE seq > ? ORDER BY seq LIMIT ?", (since, limit)
        ).fetchall()
        return [Entry(r[0], r[1], r[2], json.loads(r[3]), r[4], r[5]) for r in rows]


def verify(path: Path | str, public_key: Ed25519PublicKey, *, expected: tuple[int, str, str] | None = None) -> Report:
    """Walk the whole chain. `expected` is a checkpoint exported earlier, `(seq, hash, signature)`."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    problems: list[str] = []
    prev, last_seq, hashes = GENESIS, 0, {}
    rows = db.execute("SELECT seq, ts, kind, body, prev, hash FROM audit ORDER BY seq").fetchall()
    for seq, ts, kind, body, stored_prev, stored_hash in rows:
        if seq != last_seq + 1:
            problems.append(f"entry {seq} follows {last_seq}: entries are missing or reordered")
        if stored_prev != prev:
            problems.append(f"entry {seq}: link to the previous entry is broken")
        try:
            recomputed = entry_hash(stored_prev, ts, kind, json.loads(body))
        except ValueError:
            recomputed = ""
        if recomputed != stored_hash:
            problems.append(f"entry {seq}: content does not match its hash")
        prev, last_seq = stored_hash, seq
        hashes[seq] = stored_hash
    try:
        sigs = dict(db.execute("SELECT seq, sig FROM entry_sig").fetchall())
    except sqlite3.Error:
        sigs = {}
    for seq, digest in hashes.items():
        sig = sigs.get(seq)
        if sig is None:
            problems.append(f"entry {seq}: no signature (the entry was added or rewritten without the key)")
            continue
        try:
            public_key.verify(base64.b64decode(sig), f"{seq}:{digest}".encode())
        except (InvalidSignature, ValueError):
            problems.append(f"entry {seq}: signature is not valid")
    checkpoints = db.execute("SELECT seq, hash, sig FROM checkpoint ORDER BY seq").fetchall()
    if expected is not None:
        checkpoints.append(expected)
    for seq, digest, sig in checkpoints:
        try:
            public_key.verify(base64.b64decode(sig), f"{seq}:{digest}".encode())
        except (InvalidSignature, ValueError):
            problems.append(f"checkpoint {seq}: signature is not valid")
            continue
        if seq > last_seq:
            problems.append(f"checkpoint {seq} is beyond the end of the log ({last_seq}): the tail was cut off")
        elif seq and hashes.get(seq) != digest:
            problems.append(f"checkpoint {seq}: the log no longer matches what was signed")
    db.close()
    return Report(not problems, last_seq, tuple(problems))


def export_checkpoint(path: Path | str) -> dict[str, Any]:
    """The newest signed entry as `{seq, hash, sig}`. Store it somewhere the gateway's host cannot rewrite."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    row = db.execute(
        "SELECT a.seq, a.hash, s.sig FROM audit a JOIN entry_sig s ON s.seq = a.seq ORDER BY a.seq DESC LIMIT 1"
    ).fetchone()
    db.close()
    if row is None:
        raise SystemExit("no signed entries")
    return {"seq": row[0], "hash": row[1], "sig": row[2]}


def main() -> None:
    import argparse

    ap = argparse.ArgumentParser(prog="mcpgw-audit", description="Verify the audit log.")
    ap.add_argument("db", type=Path)
    ap.add_argument("--public-key", type=Path, help="PEM public key of the signer (needed to verify)")
    ap.add_argument("--export-checkpoint", action="store_true", help="print the newest signed entry as JSON and exit")
    ap.add_argument("--checkpoint", type=Path, help="JSON file {seq, hash, sig} exported earlier, to detect truncation")
    a = ap.parse_args()
    if a.export_checkpoint:
        print(json.dumps(export_checkpoint(a.db)))
        raise SystemExit(0)
    if a.public_key is None:
        ap.error("--public-key is required to verify")
    pub = serialization.load_pem_public_key(a.public_key.read_bytes())
    assert isinstance(pub, Ed25519PublicKey)
    expected = None
    if a.checkpoint:
        c = json.loads(a.checkpoint.read_text())
        expected = (c["seq"], c["hash"], c["sig"])
    report = verify(a.db, pub, expected=expected)
    for p in report.problems:
        print("PROBLEM:", p)
    print(f"{report.entries} entries, {'OK' if report.ok else 'TAMPERING DETECTED'}")
    raise SystemExit(0 if report.ok else 1)


if __name__ == "__main__":
    main()
