"""Unit tests for Plan 2 Contract B (Static) — Auth-Guard middleware coverage analyzer."""

from __future__ import annotations

from pathlib import Path

import pytest

from websecuritycheck.analysis.auth_guard import (
    AuthGuardSurfaceRecord,
    analyze_auth_guard_surface,
)


def test_auth_guard_detects_missing_express_middleware_in_protected_group(tmp_path: Path) -> None:
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "admin.js").write_text(
        """const express = require("express");
const router = express.Router();

router.get("/api/admin/users", requireAuth, (req, res) => {
  res.json({ users: [] });
});

router.get("/api/admin/roles", requireAuth, (req, res) => {
  res.json({ roles: [] });
});

router.get("/api/admin/export", (req, res) => {
  res.json({ csv: "secret" });
});

router.get("/health", (req, res) => {
  res.json({ ok: true });
});
""",
        encoding="utf-8",
    )

    result = analyze_auth_guard_surface(tmp_path)
    by_path = {r.path: r for r in result.records}
    assert all(isinstance(r, AuthGuardSurfaceRecord) for r in result.records)

    assert by_path["/api/admin/users"].has_auth_middleware is True
    assert "requireAuth" in by_path["/api/admin/users"].middleware_names
    assert by_path["/api/admin/roles"].has_auth_middleware is True

    export_rec = by_path["/api/admin/export"]
    assert export_rec.has_auth_middleware is False
    assert export_rec.route_group_prefix == "/api/admin"
    assert export_rec.route_group_auth_ratio == pytest.approx(2 / 3, abs=0.01)
    assert export_rec.is_anomalous_unprotected is True

    health_rec = by_path["/health"]
    assert health_rec.is_likely_public_path is True
    assert health_rec.is_anomalous_unprotected is False
    assert [a.path for a in result.anomalies] == ["/api/admin/export"]


def test_auth_guard_recognizes_fastapi_depends_and_django_decorators(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        """from fastapi import FastAPI, Depends

app = FastAPI()

@app.get("/api/orders")
def list_orders(user=Depends(get_current_user)):
    return {"orders": []}

@app.post("/login")
def login():
    return {"ok": True}

@app.delete("/api/orders/purge")
def purge_orders():
    return {"deleted": True}
""",
        encoding="utf-8",
    )
    (tmp_path / "django_views.py").write_text(
        """@app.route("/profile")
@login_required
def profile():
    return "ok"
""",
        encoding="utf-8",
    )

    result = analyze_auth_guard_surface(tmp_path)
    by_path = {r.path: r for r in result.records}

    assert by_path["/api/orders"].has_auth_middleware is True
    assert by_path["/profile"].has_auth_middleware is True
    assert by_path["/login"].is_likely_public_path is True
    assert by_path["/login"].is_anomalous_unprotected is False
    assert by_path["/api/orders/purge"].has_auth_middleware is False
    assert by_path["/api/orders/purge"].is_anomalous_unprotected is True
