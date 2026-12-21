"""Python AST misconfiguration rules for static repository auditing."""

from __future__ import annotations

import ast

from websecuritycheck.policy.redaction import redact_text

from .models import MisconfigAuditRecord

_TRUTHY_ENV_STRINGS = frozenset({"1", "true", "yes", "on"})
_SYMMETRIC_JWT_ALGOS = frozenset({"HS256", "HS384", "HS512"})
_ASYMMETRIC_JWT_PREFIXES = ("RS", "PS", "ES", "ED")


def _is_truthy_env_default(node: ast.AST) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    if node.value is True or node.value == 1:
        return True
    if isinstance(node.value, str):
        return node.value.strip().casefold() in _TRUTHY_ENV_STRINGS
    return False


def _extract_jwt_algorithm_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value.strip().upper()]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        names: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                names.append(elt.value.strip().upper())
        return names
    return []


def _audit_python_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    """Audit a single Python source file for debug and weak JWT configurations."""
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=rel_posix)
    except SyntaxError:
        return findings, seq

    def _line_excerpt(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return redact_text(lines[lineno - 1].strip(), max_chars=240)
        return ""

    for node in ast.walk(tree):
        # 1. Django / app DEBUG = True
        if isinstance(node, ast.Assign):
            if (
                isinstance(node.value, ast.Constant)
                and node.value.value is True
                and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets)
            ):
                seq += 1
                findings.append(
                    MisconfigAuditRecord(
                        audit_id=f"MIS-{seq:03d}",
                        category="DEBUG_MODE_ENABLED",
                        severity="HIGH",
                        source="STATIC_CONFIG",
                        title="Hardcoded DEBUG = True in Python configuration",
                        detail="Debug mode exposes interactive tracebacks and internal settings.",
                        target_or_file=rel_posix,
                        line=int(node.lineno),
                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                        is_deploy_blocker=True,
                    )
                )

        elif isinstance(node, ast.Call):
            fn_name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else (node.func.id if isinstance(node.func, ast.Name) else "")
            )
            obj_txt = (
                ast.unparse(node.func.value)
                if isinstance(node.func, ast.Attribute) and hasattr(ast, "unparse")
                else ""
            )

            # 2a. os.getenv("DEBUG", "True") / os.environ.get("DEBUG", "1")
            is_env_lookup = (fn_name == "getenv" and obj_txt in {"os", ""}) or (
                fn_name == "get" and obj_txt in {"os.environ", "environ"}
            )
            if (
                is_env_lookup
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                env_key = node.args[0].value.strip().upper()
                if env_key == "DEBUG" or env_key.endswith("_DEBUG"):
                    default_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                    if default_node is None:
                        for kw in node.keywords:
                            if kw.arg == "default":
                                default_node = kw.value
                                break
                    if default_node is not None and _is_truthy_env_default(default_node):
                        seq += 1
                        findings.append(
                            MisconfigAuditRecord(
                                audit_id=f"MIS-{seq:03d}",
                                category="DEBUG_MODE_ENABLED",
                                severity="MEDIUM",
                                source="STATIC_CONFIG",
                                title=f"Environment flag {env_key} defaults to truthy debug",
                                detail=(
                                    "Defaulting DEBUG env vars to a truthy value enables "
                                    "debug mode when the variable is unset in production."
                                ),
                                target_or_file=rel_posix,
                                line=int(node.lineno),
                                evidence_excerpt=_line_excerpt(int(node.lineno)),
                                is_deploy_blocker=False,
                            )
                        )

            # 2b. Flask/FastAPI app.run(debug=True)
            if fn_name == "run":
                for kw in node.keywords:
                    if (
                        kw.arg == "debug"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        seq += 1
                        findings.append(
                            MisconfigAuditRecord(
                                audit_id=f"MIS-{seq:03d}",
                                category="DEBUG_MODE_ENABLED",
                                severity="HIGH",
                                source="STATIC_CONFIG",
                                title="Application started with debug=True",
                                detail="Running with debug=True exposes debugger/stacktraces.",
                                target_or_file=rel_posix,
                                line=int(node.lineno),
                                evidence_excerpt=_line_excerpt(int(node.lineno)),
                                is_deploy_blocker=True,
                            )
                        )

            # 2c. PyJWT jwt.decode(...) weak options / algorithms
            elif (
                fn_name == "decode"
                and isinstance(node.func, ast.Attribute)
                and "jwt" in obj_txt.casefold()
            ):
                for kw in node.keywords:
                    if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                        for k_node, v_node in zip(
                            kw.value.keys, kw.value.values, strict=False
                        ):
                            if (
                                isinstance(k_node, ast.Constant)
                                and k_node.value == "verify_signature"
                                and isinstance(v_node, ast.Constant)
                                and v_node.value is False
                            ):
                                seq += 1
                                findings.append(
                                    MisconfigAuditRecord(
                                        audit_id=f"MIS-{seq:03d}",
                                        category="JWT_WEAK_CONFIG",
                                        severity="CRITICAL",
                                        source="STATIC_CONFIG",
                                        title="JWT signature verification explicitly disabled",
                                        detail="verify_signature=False accepts forged tokens.",
                                        target_or_file=rel_posix,
                                        line=int(node.lineno),
                                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                                        is_deploy_blocker=True,
                                    )
                                )
                    elif kw.arg == "algorithms":
                        if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                            seq += 1
                            findings.append(
                                MisconfigAuditRecord(
                                    audit_id=f"MIS-{seq:03d}",
                                    category="JWT_WEAK_CONFIG",
                                    severity="CRITICAL",
                                    source="STATIC_CONFIG",
                                    title="JWT decode called with algorithms=None",
                                    detail=(
                                        "Omitting an algorithm allowlist enables algorithm "
                                        "confusion or signature bypass attacks."
                                    ),
                                    target_or_file=rel_posix,
                                    line=int(node.lineno),
                                    evidence_excerpt=_line_excerpt(int(node.lineno)),
                                    is_deploy_blocker=True,
                                )
                            )
                        else:
                            algos = _extract_jwt_algorithm_names(kw.value)
                            has_none = "NONE" in algos
                            has_sym = any(a in _SYMMETRIC_JWT_ALGOS for a in algos)
                            has_asym = any(
                                a.startswith(_ASYMMETRIC_JWT_PREFIXES) for a in algos
                            )
                            if has_none:
                                seq += 1
                                findings.append(
                                    MisconfigAuditRecord(
                                        audit_id=f"MIS-{seq:03d}",
                                        category="JWT_WEAK_CONFIG",
                                        severity="CRITICAL",
                                        source="STATIC_CONFIG",
                                        title="JWT decode allows insecure 'none' algorithm",
                                        detail="Allowing 'none' accepts unsigned JWT tokens.",
                                        target_or_file=rel_posix,
                                        line=int(node.lineno),
                                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                                        is_deploy_blocker=True,
                                    )
                                )
                            elif has_sym and has_asym:
                                seq += 1
                                findings.append(
                                    MisconfigAuditRecord(
                                        audit_id=f"MIS-{seq:03d}",
                                        category="JWT_WEAK_CONFIG",
                                        severity="HIGH",
                                        source="STATIC_CONFIG",
                                        title=(
                                            "JWT decode mixes asymmetric and symmetric "
                                            "algorithms"
                                        ),
                                        detail=(
                                            "Mixing RS*/ES* with HS* algorithms enables "
                                            "HMAC key confusion attacks."
                                        ),
                                        target_or_file=rel_posix,
                                        line=int(node.lineno),
                                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                                        is_deploy_blocker=True,
                                    )
                                )

    return findings, seq


__all__ = ["_audit_python_file"]
