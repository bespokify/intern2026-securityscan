"""Unit tests for Plan 2 Contract A — Secrets Scanner with hard masking."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.secrets import SecretFindingRecord, scan_repository_secrets


def test_secrets_scanner_detects_real_secrets_and_never_leaks_raw_values(tmp_path: Path) -> None:
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    gh_token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz9823746510"
    gh_token_2 = "ghp_ZzYyXxWwVvUuTtSsRrQqPpOoNnMm87654321"
    stripe_key = "sk_live_9876543210abcdefABCDEF98765432"
    db_pass = "Sup3rS3cretDbPass99!"
    short_db_pass = "Ab9!xQ7#z"
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.py").write_text(
        f'AWS_KEY = "{aws_key}"\n'
        f'GH = "{gh_token}"  # backup="{gh_token_2}"\n'
        f'STRIPE = "{stripe_key}"\n'
        f'DATABASE_URL = "postgres://admin:{db_pass}@db.internal:5432/prod"\n'
        f'REPLICA_URL = "postgres://ro:{short_db_pass}@db2.internal:5432/prod"\n'
        "PRIVATE_KEY = '''\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        f"{pem_body}\n"
        "-----END RSA PRIVATE KEY-----\n"
        "'''\n",
        encoding="utf-8",
    )

    result = scan_repository_secrets(tmp_path)
    assert result.files_scanned == 1
    detectors = {f.detector_id for f in result.findings}
    assert "aws_access_key_id" in detectors
    assert "github_token" in detectors
    assert "stripe_live_key" in detectors
    assert "db_connection_uri_credentials" in detectors
    assert "pem_private_key" in detectors
    assert all(isinstance(f, SecretFindingRecord) for f in result.findings)
    assert all(f.is_test_or_example_path is False for f in result.findings)

    serialized = result.model_dump_json()
    for raw in (aws_key, gh_token, gh_token_2, stripe_key, db_pass, short_db_pass, pem_body):
        assert raw not in serialized, f"Raw secret leaked into serialized output: {raw[:6]}"
    assert "[REDACTED_SECRET_LEN_" in serialized
    assert "[REDACTED_PEM_BODY]" in serialized


def test_secrets_scanner_flags_test_and_example_paths_and_skips_placeholders(
    tmp_path: Path,
) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_auth.py").write_text(
        'API_KEY = "sk_live_11112222333344445555666677778888"\n',
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "STRIPE_KEY=sk_live_aaaaBBBBccccDDDDeeeeFFFF11112222\n"
        "API_SECRET=changeme\n"
        "JWT_SECRET=YOUR_API_KEY_HERE\n",
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "safe.py").write_text(
        'API_SECRET = "changeme"\n'
        'POSTGRES_PASSWORD = "changethis"\n'
        'TOKEN = "example_token_placeholder"\n'
        'EMPTY = ""\n',
        encoding="utf-8",
    )

    result = scan_repository_secrets(tmp_path)
    assert len(result.findings) == 2
    assert all(f.is_test_or_example_path is True for f in result.findings)
    assert all(f.file_path != "src/safe.py" for f in result.findings)


def test_secrets_scanner_skips_ignored_dirs_and_binary_or_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text(
        'const k = "sk_live_9876543210abcdefABCDEF98765432";\n',
        encoding="utf-8",
    )
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01\x02sk_live_9876543210abcdefABCDEF98765432")
    (tmp_path / "huge.txt").write_text("a" * 2048, encoding="utf-8")

    result = scan_repository_secrets(tmp_path, max_file_bytes=1024)
    assert result.findings == ()
    assert result.skipped_files >= 2
