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


def test_auth_guard_fastapi_current_user_vs_session_dep_and_admin_post_users(
    tmp_path: Path,
) -> None:
    (tmp_path / "routes.py").write_text(
        """from fastapi import APIRouter

router = APIRouter()

@router.get("/api/users/me")
def read_me(session: SessionDep, current_user: CurrentUser):
    return current_user

@router.get("/api/users/unprotected")
def read_unprotected(session: SessionDep):
    # Note: auth_required in comment must not count as auth guard
    return {"role": "guest"}

@router.post("/api/roles/assign")
def assign_role(session: SessionDep, body: RoleUpdate):
    return {"ok": True}

@router.post("/api/users")
def register_user(body: UserCreate):
    return {"created": True}

@router.post("/api/admin/users")
def admin_create_user(body: UserCreate):
    return {"created": True}
""",
        encoding="utf-8",
    )

    result = analyze_auth_guard_surface(tmp_path)
    by_key = {(r.method, r.path): r for r in result.records}

    assert by_key[("GET", "/api/users/me")].has_auth_middleware is True
    # SessionDep (DB session) and body comments MUST NOT count as auth!
    assert by_key[("GET", "/api/users/unprotected")].has_auth_middleware is False
    assert by_key[("GET", "/api/users/unprotected")].is_anomalous_unprotected is True
    # RoleUpdate Pydantic body MUST NOT count as auth!
    assert by_key[("POST", "/api/roles/assign")].has_auth_middleware is False
    assert by_key[("POST", "/api/roles/assign")].is_anomalous_unprotected is True
    # POST /api/users is public registration; POST /api/admin/users is NOT public!
    assert by_key[("POST", "/api/users")].is_likely_public_path is True
    assert by_key[("POST", "/api/admin/users")].is_likely_public_path is False
    assert by_key[("POST", "/api/admin/users")].is_anomalous_unprotected is True


def test_auth_guard_skips_fastapi_router_mounted_only_in_local_env(tmp_path: Path) -> None:
    routes_dir = tmp_path / "app" / "api" / "routes"
    routes_dir.mkdir(parents=True)
    for name, prefix in (("private", "private"), ("admin", "admin")):
        (routes_dir / f"{name}.py").write_text(
            "from fastapi import APIRouter\n"
            f"router = APIRouter(prefix='/{prefix}')\n"
            "@router.post('/users')\n"
            f"def create_{name}_user():\n    return {{'ok': True}}\n",
            encoding="utf-8",
        )
    (tmp_path / "app" / "api" / "main.py").write_text(
        "from fastapi import APIRouter\n"
        "from app.api.routes import admin, private\n"
        "api_router = APIRouter()\n"
        "api_router.include_router(admin.router)\n"
        "if settings.ENVIRONMENT == 'local':\n"
        "    api_router.include_router(private.router)\n",
        encoding="utf-8",
    )
    result = analyze_auth_guard_surface(tmp_path)
    paths = [record.path for record in result.anomalies]
    assert "/admin/users" in paths
    assert "/private/users" not in paths


def test_auth_guard_dev_router_resolution_handles_duplicate_stems_and_venv(tmp_path: Path) -> None:
    (tmp_path / ".venv" / "lib").mkdir(parents=True)
    (tmp_path / ".venv" / "lib" / "private.py").write_text("# third-party\n", encoding="utf-8")

    local_dir = tmp_path / "app" / "api" / "local_routes"
    prod_dir = tmp_path / "app" / "api" / "prod_routes"
    local_dir.mkdir(parents=True)
    prod_dir.mkdir(parents=True)

    (local_dir / "private.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/local-private')\n"
        "@router.post('/users')\n"
        "def create_dev_user(): return {}\n",
        encoding="utf-8",
    )
    (prod_dir / "private.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/prod-private')\n"
        "@router.post('/users')\n"
        "def create_prod_user(): return {}\n",
        encoding="utf-8",
    )
    (tmp_path / "app" / "api" / "main.py").write_text(
        "from fastapi import APIRouter\n"
        "from app.api.local_routes import private as local_private\n"
        "from app.api.prod_routes import private as prod_private\n"
        "api_router = APIRouter()\n"
        "api_router.include_router(prod_private.router)\n"
        "if settings.ENVIRONMENT == 'local':\n"
        "    api_router.include_router(local_private.router)\n",
        encoding="utf-8",
    )
    res = analyze_auth_guard_surface(tmp_path)
    paths = [a.path for a in res.anomalies]
    assert "/prod-private/users" in paths
    assert "/local-private/users" not in paths


def test_auth_guard_dev_router_skips_else_branch_and_handles_conditional_imports(
    tmp_path: Path,
) -> None:
    routes_dir = tmp_path / "app" / "api" / "routes"
    routes_dir.mkdir(parents=True)
    for name in ("dev_only", "prod_else", "unmatched_ext"):
        (routes_dir / f"{name}.py").write_text(
            "from fastapi import APIRouter\n"
            f"router = APIRouter(prefix='/{name}')\n"
            "@router.post('/users')\n"
            f"def create_{name}(): return {{}}\n",
            encoding="utf-8",
        )
    (tmp_path / "app" / "api" / "main.py").write_text(
        "from fastapi import APIRouter\n"
        "from third_party_pkg import unmatched_ext\n"
        "from app.api.routes import prod_else\n"
        "api_router = APIRouter()\n"
        "if settings.ENVIRONMENT == 'local':\n"
        "    from app.api.routes import dev_only\n"
        "    api_router.include_router(dev_only.router)\n"
        "    api_router.include_router(unmatched_ext.router)\n"
        "else:\n"
        "    api_router.include_router(prod_else.router)\n",
        encoding="utf-8",
    )
    res = analyze_auth_guard_surface(tmp_path)
    paths = [a.path for a in res.anomalies]
    assert "/dev_only/users" not in paths
    assert "/prod_else/users" in paths
    assert "/unmatched_ext/users" in paths


def test_auth_guard_recognizes_fastapi_env_and_suffixed_env_vars(tmp_path: Path) -> None:
    routes_dir = tmp_path / "backend" / "app" / "api" / "routes"
    routes_dir.mkdir(parents=True)
    for name in ("private", "admin"):
        (routes_dir / f"{name}.py").write_text(
            "from fastapi import APIRouter\n"
            f"router = APIRouter(prefix='/{name}')\n"
            "@router.post('/users')\n"
            f"def create_{name}(): return {{}}\n",
            encoding="utf-8",
        )
    (tmp_path / "backend" / "app" / "api" / "main.py").write_text(
        "from fastapi import APIRouter\n"
        "from app.api.routes import admin, private\n"
        "api_router = APIRouter()\n"
        "api_router.include_router(admin.router)\n"
        "if settings.FASTAPI_ENV == 'development':\n"
        "    api_router.include_router(private.router)\n",
        encoding="utf-8",
    )
    res = analyze_auth_guard_surface(tmp_path)
    paths = [a.path for a in res.anomalies]
    assert "/admin/users" in paths
    assert "/private/users" not in paths
