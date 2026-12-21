"""Offline unit and security contract tests for Layer 6 Nuclei CVE tool."""

from __future__ import annotations

import asyncio
import json
from functools import wraps
from pathlib import Path

import pytest
import yaml

from mcp_servers.websec_tools import server
from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import nuclei


def async_test(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        return asyncio.run(function(*args, **kwargs))

    return wrapper


def _write_allowlist(root: Path, entries: dict[str, tuple[str, Path]]) -> None:
    import hashlib

    templates: dict[str, dict] = {}
    for ref, (tpl_id, path) in entries.items():
        digest = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        templates[ref] = {
            "template_id": tpl_id,
            "file": path.name,
            "sha256": digest,
        }
    (root / "allowlist.json").write_text(
        json.dumps({"schema_version": "0.2.0", "templates": templates}),
        encoding="utf-8",
    )


def _write_safe_template(root: Path, filename: str = "cve-demo.yaml", *, pin: bool = True) -> Path:
    tpl = root / filename
    tpl.write_text(
        """id: cve-2021-41773-safe
info:
  name: Safe CVE Demo Check
  severity: high
  tags: cve,http,safe
  classification:
    cve-id: CVE-2021-41773
http:
  - method: GET
    path:
      - "{{BaseURL}}/status"
    matchers:
      - type: status
        name: status-ok
        status:
          - 200
""",
        encoding="utf-8",
    )
    if pin:
        _write_allowlist(root, {"tpl-cve-2021-41773-safe": ("cve-2021-41773-safe", tpl)})
    return tpl


@async_test
async def test_check_cve_nuclei_runs_safe_argv_isolates_config_and_redacts_secrets(tmp_path: Path):
    tpl = _write_safe_template(tmp_path)
    captured_argv: list[str] = []
    captured_cfg: dict = {}

    async def fake_runner(argv: list[str], timeout: float) -> tuple[int, bytes, bytes]:
        captured_argv.extend(argv)
        out_path = Path(argv[argv.index("-o") + 1])
        cfg_path = Path(argv[argv.index("-config") + 1])
        captured_cfg.update(yaml.safe_load(cfg_path.read_text(encoding="utf-8")))
        record = {
            "template-id": "cve-2021-41773-safe",
            "info": {
                "name": "Safe CVE Demo Check",
                "severity": "high",
                "classification": {"cve-id": ["CVE-2021-41773"]},
            },
            "matcher-name": "status-ok",
            "matcher-status": True,
            "matched-at": "https://api.example.com/status",
            "request": (
                "GET /status HTTP/1.1\r\n"
                "Authorization: Bearer super-secret-jwt\r\n"
                "Cookie: session=secret-session-cookie\r\n"
            ),
            "response": "HTTP/1.1 200 OK\r\n\r\nvulnerable-marker",
        }
        out_path.write_text(json.dumps(record) + "\n", encoding="utf-8")
        return 0, b"", b""

    res = await nuclei.check_cve_nuclei(
        "https://api.example.com",
        [tpl],
        cve_id="CVE-2021-41773",
        headers={"Authorization": "Bearer super-secret-jwt"},
        cookies={"session": "secret-session-cookie"},
        allowlist_root=tmp_path,
        runner=fake_runner,
        executable="/usr/bin/nuclei",
    )

    assert "-ni" in captured_argv
    assert "-duc" in captured_argv
    assert "-jsonl" in captured_argv
    assert "-irr" in captured_argv
    assert not any(flag in captured_argv for flag in nuclei.FORBIDDEN_FLAGS)
    assert not Path(captured_argv[captured_argv.index("-config") + 1]).exists()
    assert any("Authorization: Bearer" in h for h in captured_cfg.get("header", []))
    assert any("Cookie: session=secret-session-cookie" in h for h in captured_cfg.get("header", []))

    data = res["data"]
    assert data["executed_template_ids"] == ["cve-2021-41773-safe"]
    assert data["matched_template_ids"] == ["cve-2021-41773-safe"]
    assert data["matcher_names"] == ["status-ok"]
    assert len(data["findings"]) == 1
    assert len(data["artifact_manifests"]) == 2
    for manifest in data["artifact_manifests"]:
        assert manifest["redaction_applied"] is True
        assert "super-secret-jwt" not in manifest["content"]
        assert "secret-session-cookie" not in manifest["content"]


def test_validate_allowlisted_template_blocks_traversal_oob_and_unsafe_protocols(tmp_path: Path):
    root = tmp_path / "allowlist"
    root.mkdir()
    outside = _write_safe_template(tmp_path, "outside.yaml", pin=False)

    with pytest.raises(ToolError) as exc_escape:
        nuclei.validate_allowlisted_template(outside, allowlist_root=root)
    assert exc_escape.value.code == "E_INVALID_ARGUMENT"

    oob_tpl = root / "oob.yaml"
    oob_tpl.write_text(
        "id: bad-oob\ninfo:\n  name: Bad\nhttp:\n  - path: ['{{interactsh-url}}']\n",
        encoding="utf-8",
    )
    code_tpl = root / "code.yaml"
    code_tpl.write_text(
        "id: bad-code\ninfo:\n  name: Bad\ncode:\n  - engine: ['sh']\n",
        encoding="utf-8",
    )
    dos_tpl = root / "dos.yaml"
    dos_tpl.write_text(
        "id: bad-dos\ninfo:\n  name: Bad\n  tags: cve,dos\nhttp:\n  - method: GET\n",
        encoding="utf-8",
    )
    # Pin all three so static YAML inspection runs after SHA-256 verification.
    _write_allowlist(
        root,
        {
            "tpl-bad-oob": ("bad-oob", oob_tpl),
            "tpl-bad-code": ("bad-code", code_tpl),
            "tpl-bad-dos": ("bad-dos", dos_tpl),
        },
    )
    with pytest.raises(ToolError) as exc_oob:
        nuclei.validate_allowlisted_template(oob_tpl, allowlist_root=root)
    assert exc_oob.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_code:
        nuclei.validate_allowlisted_template(code_tpl, allowlist_root=root)
    assert exc_code.value.code == "E_INVALID_ARGUMENT"

    with pytest.raises(ToolError) as exc_dos:
        nuclei.validate_allowlisted_template(dos_tpl, allowlist_root=root)
    assert exc_dos.value.code == "E_INVALID_ARGUMENT"


def test_assert_safe_argv_and_repo_starter_template():
    with pytest.raises(ToolError) as exc_flag:
        nuclei._assert_safe_argv(
            [
                "nuclei",
                "-u",
                "https://api.example.com",
                "-t",
                "a.yaml",
                "-ni",
                "-duc",
                "-jsonl",
                "-headless",
            ]
        )
    assert exc_flag.value.code == "E_INVALID_ARGUMENT"

    starter_root = nuclei.resolve_templates_root()
    tpl_id, resolved = nuclei.validate_allowlisted_template(
        "safe-http-reachability-check.yaml", allowlist_root=starter_root
    )
    assert tpl_id == "safe-http-reachability-check"
    assert resolved.is_file()
    assert "check_cve_nuclei" in [tool.__name__ for tool in server.TOOLS]


def test_all_allowlisted_templates_pass_safety_and_sha256_pin():
    import hashlib

    root = nuclei.resolve_templates_root()
    allowlist = json.loads((root / "allowlist.json").read_text(encoding="utf-8"))
    templates = allowlist["templates"]
    assert len(templates) >= 5
    for ref, meta in templates.items():
        tpl_id, resolved = nuclei.validate_allowlisted_template(meta["file"], allowlist_root=root)
        assert tpl_id == meta["template_id"], ref
        actual_sha = hashlib.sha256(resolved.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        assert actual_sha == meta["sha256"], f"SHA-256 mismatch for {ref}"
