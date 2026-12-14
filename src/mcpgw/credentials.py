"""Upstream credential store: secrets are encrypted at rest (AES-256-GCM) and only the connector reads them.

The file holds `{name: {nonce, ciphertext}}`; the upstream name is bound as associated data so a ciphertext cannot be
moved to another upstream. The key comes from the environment or a key file, never from the store itself.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CredentialError(Exception):
    pass


def new_key() -> str:
    return base64.urlsafe_b64encode(AESGCM.generate_key(bit_length=256)).decode()


class CredentialStore:
    def __init__(self, path: Path, key: str) -> None:
        raw = base64.urlsafe_b64decode(key)
        if len(raw) != 32:
            raise CredentialError("key must be 32 bytes, base64url encoded")
        self._aes = AESGCM(raw)
        self.path = path
        self._data: dict[str, dict[str, str]] = json.loads(path.read_text()) if path.exists() else {}

    @classmethod
    def from_environment(cls, path: Path, variable: str = "MCPGW_CREDENTIAL_KEY") -> CredentialStore:
        key = os.environ.get(variable)
        if not key:
            raise CredentialError(f"set {variable} (generate one with `python -m mcpgw.credentials`)")
        return cls(path, key)

    def put(self, upstream: str, headers: dict[str, str]) -> None:
        nonce = os.urandom(12)
        plain = json.dumps(headers, sort_keys=True).encode()
        sealed = self._aes.encrypt(nonce, plain, upstream.encode())
        self._data[upstream] = {
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(sealed).decode(),
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, indent=1))
        tmp.chmod(0o600)
        tmp.replace(self.path)

    def get(self, upstream: str) -> dict[str, str]:
        entry = self._data.get(upstream)
        if entry is None:
            raise CredentialError(f"no credential stored for {upstream!r}")
        try:
            plain = self._aes.decrypt(
                base64.b64decode(entry["nonce"]), base64.b64decode(entry["ciphertext"]), upstream.encode()
            )
        except InvalidTag as e:
            raise CredentialError(f"credential for {upstream!r} is corrupt or the key is wrong") from e
        value: dict[str, str] = json.loads(plain)
        return value

    def names(self) -> list[str]:
        return sorted(self._data)


if __name__ == "__main__":
    print(new_key())
