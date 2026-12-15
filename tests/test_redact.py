import pytest

from mcpgw.redact import Redactor, entropy


@pytest.mark.parametrize(
    ("secret", "kind"),
    [
        ("AKIAIOSFODNN7EXAMPLE", "aws-access-key"),
        ("ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8", "github-token"),
        ("sk-" + "proj_abcDEF123456ghiJKL789", "api-key"),
        ("xoxb-1234567890-abcdefghij", "slack-token"),
        ("eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIzNDU2", "jwt"),
        ("Bearer abcdefghijklmnop1234", "bearer"),
        ("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----", "private-key"),
    ],
)
def test_known_formats(secret: str, kind: str) -> None:
    r = Redactor()
    out = r.text(f"before {secret} after")
    assert secret not in out and f"[REDACTED:{kind}]" in out and out.startswith("before") and out.endswith("after")


def test_exact_secrets_even_when_short_or_odd() -> None:
    r = Redactor(["hunter2hunter2", "tiny"])  # "tiny" is below the length floor of 6: not treated as a secret
    assert r.text("pw=hunter2hunter2!") == "pw=[REDACTED:known-secret]!"
    assert r.text("a tiny cat") == "a tiny cat"


def test_entropy_rule_catches_random_tokens_but_not_ordinary_text() -> None:
    r = Redactor()
    token = "kJ8sd0Qp3ZxV7mN2bR5tY9wL1cF4hG6a"  # 32 mixed characters
    assert entropy(token) > 4.3 and "[REDACTED:high-entropy]" in r.text(f"key {token}")
    for harmless in [
        "/srv/shared/reports/quarterly-summary-final-version.txt",
        "ticket-20481-assigned-to-alice-high-priority",
        "a" * 40,
        "0123456789abcdef0123456789abcdef0123456789abcdef",  # hex hash: entropy is at most 4 bits per character
        "The quick brown fox jumps over the lazy dog again and again",
    ]:
        assert r.text(harmless) == harmless, harmless


def test_json_walk_redacts_nested_strings_not_keys_or_numbers() -> None:
    r = Redactor(["supersecretvalue"])
    out = r.json({"a": ["x supersecretvalue", {"b": 3, "supersecretvalue": "k"}], "n": 1.5, "t": True})
    assert out == {"a": ["x [REDACTED:known-secret]", {"b": 3, "supersecretvalue": "k"}], "n": 1.5, "t": True}
    assert r.total == 1
