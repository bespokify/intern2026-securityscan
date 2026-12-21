"""Unit and integration tests for Deterministic AST Route Binding Extraction (M2-T03b)."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import pytest

from test_analysis.fixtures import make_endpoint, make_shop_analysis_request_with_scope
from websecuritycheck.analysis.correlation import (
    CorrelationTrustPolicy,
    RouteBindingArtifactRef,
    verify_route_binding_artifact,
)
from websecuritycheck.analysis.opengrep_adapter import resolve_source_snapshot
from websecuritycheck.analysis.route_binding import (
    METHOD_CLOUDFLARE_WORKER,
    METHOD_DIGEST_CLOUDFLARE_WORKER,
    METHOD_DIGEST_JS_ROUTER,
    METHOD_DIGEST_PY_DECORATOR,
    METHOD_JS_ROUTER,
    METHOD_PY_DECORATOR,
    REVIEWED_STATIC_ROUTE_PRODUCER,
    _extract_js_ts_routes,
    _extract_python_routes,
    extract_route_bindings,
)
from websecuritycheck.domain import TestingMode

CLOUDFLARE_TARGETS_ROOT = (
    Path(__file__).parents[2] / "test-targets" / "cloudflare" / "targets"
)

SYNTHETIC_CF_WORKER = b"""
export default {
    async fetch(request, env, ctx) {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;

        if (path === "/search" && method === "GET") {
            const q = url.searchParams.get("q");
            eval(q); // line 11 sink
            return new Response("Search result");
        }

        if (path === "/form") {
            if (method === "POST") {
                const data = await request.formData();
                eval(data.get("name")); // line 18 sink
                return new Response("Form processed");
            }
            return new Response("Form page");
        }

        if (path === "/api/health") {
            return new Response(JSON.stringify({ status: "ok" }));
        }

        return new Response("Not Found", { status: 404 });
    }
};
"""


# ---------------------------------------------------------------------------
# 1. Cloudflare Workers AST Extraction (Tree-sitter JS)
# ---------------------------------------------------------------------------


def test_cloudflare_worker_ast_extraction_synthetic() -> None:
    dummy_path = Path("src/index.js")
    routes, limitations, warnings = _extract_js_ts_routes(
        dummy_path, "src/index.js", SYNTHETIC_CF_WORKER, is_ts=False
    )

    assert not limitations
    assert not warnings
    assert len(routes) == 3

    paths = {r.path_template: r for r in routes}
    assert "/search" in paths
    assert "/form" in paths
    assert "/api/health" in paths

    search_route = paths["/search"]
    assert search_route.methods == ("GET",)
    assert search_route.extraction_method == METHOD_CLOUDFLARE_WORKER
    assert search_route.extraction_method_digest == METHOD_DIGEST_CLOUDFLARE_WORKER
    # Line 11 sink falls within search route
    assert search_route.start_line <= 11 <= search_route.end_line

    form_route = paths["/form"]
    assert "POST" in form_route.methods
    # Line 18 sink falls within form route
    assert form_route.start_line <= 18 <= form_route.end_line


@pytest.mark.skipif(
    not (CLOUDFLARE_TARGETS_ROOT / "basic" / "src" / "index.js").exists(),
    reason="Cloudflare live targets only present on Kali or test/cloudflare-targets branch",
)
def test_cloudflare_worker_basic_target_extraction() -> None:
    basic_index = CLOUDFLARE_TARGETS_ROOT / "basic" / "src" / "index.js"
    c_bytes = basic_index.read_bytes()
    routes, limitations, _warnings = _extract_js_ts_routes(
        basic_index, "src/index.js", c_bytes, is_ts=False
    )

    assert not limitations
    paths = {r.path_template: r for r in routes}
    assert "/search" in paths
    assert paths["/search"].start_line <= 144 <= paths["/search"].end_line


# ---------------------------------------------------------------------------
# 2. Python AST Route Extraction (Standard Library AST)
# ---------------------------------------------------------------------------


def test_python_decorator_route_extraction() -> None:
    py_code = '''
from flask import Flask, request
app = Flask(__name__)

@app.route("/login", methods=["GET", "POST"])
def login_handler():
    username = request.form.get("username")
    return "ok"

@app.get("/api/v1/items")
def list_items():
    return {"items": []}

@app.post("/api/v1/items")
def create_item():
    return {"created": True}
'''
    dummy_path = Path("app.py")
    routes, limitations, warnings = _extract_python_routes(
        dummy_path, "app.py", py_code.encode("utf-8")
    )

    assert not limitations
    assert not warnings
    assert len(routes) == 3

    paths = {(r.path_template, frozenset(r.methods)): r for r in routes}
    assert ("/login", frozenset({"GET", "POST"})) in paths
    assert ("/api/v1/items", frozenset({"GET"})) in paths
    assert ("/api/v1/items", frozenset({"POST"})) in paths

    r_login = paths[("/login", frozenset({"GET", "POST"}))]
    assert r_login.extraction_method == METHOD_PY_DECORATOR
    assert r_login.extraction_method_digest == METHOD_DIGEST_PY_DECORATOR
    assert r_login.start_line == 6
    assert r_login.end_line == 8


# ---------------------------------------------------------------------------
# 3. JS/Express Router Call AST Extraction
# ---------------------------------------------------------------------------


def test_js_router_call_extraction() -> None:
    js_code = b"""
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
    res.send('users list');
});

app.post('/users', (req, res) => {
    res.send('user created');
});

const apiRouter = express.Router();
apiRouter.delete('/items', (req, res) => {
    res.send('deleted');
});
"""
    dummy_path = Path("server.js")
    routes, limitations, _warnings = _extract_js_ts_routes(
        dummy_path, "server.js", js_code, is_ts=False
    )

    assert not limitations
    assert len(routes) == 3

    paths = {(r.path_template, frozenset(r.methods)): r for r in routes}
    assert ("/users", frozenset({"GET"})) in paths
    assert ("/users", frozenset({"POST"})) in paths
    assert ("/items", frozenset({"DELETE"})) in paths

    r_users = paths[("/users", frozenset({"GET"}))]
    assert r_users.extraction_method == METHOD_JS_ROUTER
    assert r_users.extraction_method_digest == METHOD_DIGEST_JS_ROUTER


# ---------------------------------------------------------------------------
# 4. Negative Cases & Error Resilience
# ---------------------------------------------------------------------------


def test_unanchored_regex_and_comments_are_ignored() -> None:
    js_code = b"""
export default {
    async fetch(request) {
        const url = new URL(request.url);
        // comment: if (url.pathname === "/commented/route") { return 1; }
        if (url.pathname.includes("/unanchored")) {
            return new Response("ok");
        }
        if (/api\\/v1/.test(url.pathname)) {
            return new Response("unanchored regex");
        }
        return new Response("fallback");
    }
}
"""
    dummy_path = Path("worker.js")
    routes, limitations, _warnings = _extract_js_ts_routes(
        dummy_path, "worker.js", js_code, is_ts=False
    )

    assert not limitations
    # None of the unanchored / commented routes should be extracted
    assert len(routes) == 0


def test_syntax_errors_handled_gracefully() -> None:
    broken_py = b"def syntax_error( unfinished business..."
    dummy_path = Path("broken.py")
    routes, _limitations, warnings = _extract_python_routes(
        dummy_path, "broken.py", broken_py
    )
    assert not routes
    assert any("SYNTAX" in w for w in warnings)


# ---------------------------------------------------------------------------
# 5. End-to-End extract_route_bindings & Verification Against Trust Policy
# ---------------------------------------------------------------------------


def test_extract_route_bindings_e2e_and_verification() -> None:
    import subprocess
    with tempfile.TemporaryDirectory(prefix="m2_route_test_") as tmp_dir:
        repo_path = Path(tmp_dir)
        src_dir = repo_path / "src"
        src_dir.mkdir(parents=True)
        (src_dir / "index.js").write_bytes(SYNTHETIC_CF_WORKER)

        subprocess.run(["git", "init", "-q"], cwd=repo_path, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_path, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"],
            cwd=repo_path,
            check=True,
        )
        subprocess.run(["git", "add", "."], cwd=repo_path, check=True)
        subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo_path, check=True)

        endpoints = [
            make_endpoint(path="/search", method="GET"),
            make_endpoint(path="/form", method="POST"),
        ]

        snapshot = resolve_source_snapshot(repo_path)

        request = make_shop_analysis_request_with_scope(
            source_repo_path=str(repo_path.resolve()),
            source_repository_ref=str(repo_path.resolve()),
            testing_mode=TestingMode.GRAYBOX,
        )
        request.target_model.endpoints = endpoints

        result = extract_route_bindings(request)
        assert not result.limitations
        assert len(result.route_binding_artifacts) == 2
        assert len(result.analysis_evidence_records) == 2
        assert len(result.artifact_manifests) == 2

        # Verify artifacts and trust policy integration
        trust_policy = CorrelationTrustPolicy(
            trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,)
        )

        full_request = request.model_copy(
            update={"evidence_records": list(result.analysis_evidence_records)}
        )

        for art_ref in result.route_binding_artifacts:
            assert isinstance(art_ref, RouteBindingArtifactRef)
            binding, reason = verify_route_binding_artifact(
                art_ref, full_request, trust_policy=trust_policy
            )
            assert reason == "VERIFIED"
            assert binding is not None
            assert binding.source_revision == snapshot.source_revision
            assert binding.source_tree_sha256 == snapshot.tree_sha256
            assert binding.file_path == "src/index.js"
            if binding.path == "/search":
                assert binding.start_line <= 11 <= binding.end_line
            elif binding.path == "/form":
                assert binding.start_line <= 18 <= binding.end_line


def test_blackbox_testing_mode_refuses_route_extraction() -> None:
    request = make_shop_analysis_request_with_scope(
        source_repo_path=None,
        source_repository_ref=None,
        testing_mode=TestingMode.BLACKBOX,
    )

    result = extract_route_bindings(request)
    assert len(result.route_binding_artifacts) == 0
    assert any("BLACKBOX" in lim for lim in result.limitations)


# ---------------------------------------------------------------------------
# Phase 3A: Route Binding v2 (Mounted Prefixes, Chained Routes, Controllers, Django)
# ---------------------------------------------------------------------------


def test_js_express_chained_route_named_controller_and_same_file_mount() -> None:
    source = b"""
const express = require("express");
const app = express();
const usersRouter = express.Router();

function handleSearch(req, res) {
  const q = req.query.q;
  res.send(q);
}

usersRouter.get("/search", authMiddleware, handleSearch);

usersRouter
  .route("/items/:id")
  .get((req, res) => {
    res.json({ id: req.params.id });
  })
  .post((req, res) => {
    res.json({ ok: true });
  });

app.use("/api/v1", usersRouter);
"""
    routes, limitations, warnings = _extract_js_ts_routes(
        Path("src/app.js"), "src/app.js", source, is_ts=False
    )
    assert not limitations
    assert not warnings

    by_key = {(r.path_template, r.methods): r for r in routes}
    assert ("/api/v1/search", ("GET",)) in by_key
    search_r = by_key[("/api/v1/search", ("GET",))]
    # Named controller span points to handleSearch body (lines 6-9), not app.get call (line 11).
    assert search_r.start_line == 6
    assert search_r.end_line == 9

    assert ("/api/v1/items/:id", ("GET",)) in by_key
    assert ("/api/v1/items/:id", ("POST",)) in by_key


def test_python_fastapi_router_flask_blueprint_and_django_path_extraction() -> None:
    from websecuritycheck.analysis.route_binding import (
        METHOD_DIGEST_PY_DJANGO_URL,
        METHOD_PY_DJANGO_URL,
    )

    fastapi_src = """
from fastapi import APIRouter

router = APIRouter(prefix="/api/v1")

@router.get("/items/{item_id}")
def get_item(item_id: str):
    return {"id": item_id}
"""
    routes, lims, warns = _extract_python_routes(Path("items.py"), "items.py", fastapi_src)
    assert not lims and not warns
    assert len(routes) == 1
    assert routes[0].path_template == "/api/v1/items/{item_id}"
    assert routes[0].methods == ("GET",)

    flask_src = """
from flask import Blueprint

bp = Blueprint("users", __name__, url_prefix="/admin")

@bp.route("/audit", methods=["GET", "POST"])
def audit():
    return "ok"
"""
    f_routes, _, _ = _extract_python_routes(Path("admin.py"), "admin.py", flask_src)
    assert len(f_routes) == 1
    assert f_routes[0].path_template == "/admin/audit"
    assert f_routes[0].methods == ("GET", "POST")

    django_src = """
from django.urls import path, re_path

def item_detail(request, item_id):
    return item_id

urlpatterns = [
    path("items/<int:item_id>/", item_detail),
    re_path(r"^legacy/(?P<slug>[a-z]+)/$", item_detail),
]
"""
    d_routes, _, _ = _extract_python_routes(Path("urls.py"), "urls.py", django_src)
    assert len(d_routes) == 2
    by_path = {r.path_template: r for r in d_routes}
    assert "/items/{item_id}" in by_path
    assert "/legacy/{slug}" in by_path
    assert by_path["/items/{item_id}"].extraction_method == METHOD_PY_DJANGO_URL
    assert by_path["/items/{item_id}"].extraction_method_digest == METHOD_DIGEST_PY_DJANGO_URL
    assert by_path["/items/{item_id}"].start_line == 4


def test_cross_file_express_and_fastapi_and_django_mounts_end_to_end() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        (repo / "src" / "routes").mkdir(parents=True)
        (repo / "app" / "routers").mkdir(parents=True)
        (repo / "shop").mkdir(parents=True)

        # Express cross-file mount
        (repo / "src" / "routes" / "orders.js").write_text(
            """const express = require("express");
const router = express.Router();
router.get("/search", (req, res) => {
  res.send(req.query.q);
});
module.exports = router;
""",
            encoding="utf-8",
        )
        (repo / "src" / "server.js").write_text(
            """const express = require("express");
const ordersRouter = require("./routes/orders");
const app = express();
app.use("/api/v2/orders", ordersRouter);
""",
            encoding="utf-8",
        )

        # FastAPI cross-file include_router
        (repo / "app" / "routers" / "users.py").write_text(
            """from fastapi import APIRouter
router = APIRouter(prefix="/users")

@router.get("/{user_id}")
def get_user(user_id: str):
    return user_id
""",
            encoding="utf-8",
        )
        (repo / "app" / "main.py").write_text(
            """from fastapi import FastAPI
from .routers import users
app = FastAPI()
app.include_router(users.router, prefix="/v1")
""",
            encoding="utf-8",
        )

        # Django cross-file include + views.py resolution
        (repo / "shop" / "views.py").write_text(
            """def product_view(request, product_id):
    return product_id
""",
            encoding="utf-8",
        )
        (repo / "shop" / "urls.py").write_text(
            """from django.urls import path
from . import views
urlpatterns = [
    path("products/<int:product_id>/", views.product_view),
]
""",
            encoding="utf-8",
        )
        (repo / "urls.py").write_text(
            """from django.urls import include, path
urlpatterns = [
    path("store/", include("shop.urls")),
]
""",
            encoding="utf-8",
        )

        import subprocess

        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)

        ep_js = make_endpoint(method="GET", path="/api/v2/orders/search")
        ep_py = make_endpoint(method="GET", path="/v1/users/{user_id}")
        ep_dj = make_endpoint(method="GET", path="/store/products/{product_id}")
        request = make_shop_analysis_request_with_scope(
            source_repo_path=str(repo),
            source_repository_ref=str(repo),
            testing_mode=TestingMode.WHITEBOX,
        )
        request.target_model.endpoints = [ep_js, ep_py, ep_dj]
        result = extract_route_bindings(request)
        assert not result.limitations
        assert len(result.route_binding_artifacts) == 3

        trust_policy = CorrelationTrustPolicy(
            trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,)
        )
        full_req = request.model_copy(
            update={"evidence_records": list(result.analysis_evidence_records)}
        )
        bindings = {}
        for art in result.route_binding_artifacts:
            binding, reason = verify_route_binding_artifact(
                art, full_req, trust_policy=trust_policy
            )
            assert reason == "VERIFIED"
            assert binding is not None
            bindings[binding.endpoint_id] = binding

        assert bindings[ep_js.endpoint_id].file_path == "src/routes/orders.js"
        assert bindings[ep_py.endpoint_id].file_path == "app/routers/users.py"
        assert bindings[ep_dj.endpoint_id].file_path == "shop/views.py"
        assert bindings[ep_dj.endpoint_id].start_line == 1


def test_cross_file_aliased_single_router_export_applies_mount_prefix() -> None:
    import subprocess

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        (repo / "src" / "routes").mkdir(parents=True)
        # Declares local var `r` but is imported by named alias `ordersRouter`.
        (repo / "src" / "routes" / "orders.js").write_text(
            """const r = express.Router();
r.get("/list", (req, res) => {
  res.send(req.query.q);
});
export { r as ordersRouter };
""",
            encoding="utf-8",
        )
        (repo / "src" / "app.js").write_text(
            """import { ordersRouter } from "./routes/orders";
const app = express();
app.use("/api/v3/orders", ordersRouter);
""",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)

        ep = make_endpoint(method="GET", path="/api/v3/orders/list")
        request = make_shop_analysis_request_with_scope(
            source_repo_path=str(repo),
            source_repository_ref=str(repo),
            testing_mode=TestingMode.WHITEBOX,
        )
        request.target_model.endpoints = [ep]
        result = extract_route_bindings(request)
        assert not result.limitations
        assert len(result.route_binding_artifacts) == 1
        assert result.route_binding_artifacts[0].manifest.metadata["file_path"] == (
            "src/routes/orders.js"
        )


def test_ts_namespace_import_middleware_factory_and_default_cjs_exports() -> None:
    import subprocess

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        (repo / "routes").mkdir(parents=True)

        # 1. Namespace import + exported factory function + helper function in same file
        (repo / "routes" / "search.ts").write_text(
            """import { type Request, type Response } from "express";

function helperFormat(v: string) {
  return v.trim();
}

export function searchProducts() {
  return (req: Request, res: Response) => {
    const q = helperFormat(String(req.query.q ?? ""));
    models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${q}%'`);
    res.json([]);
  };
}
""",
            encoding="utf-8",
        )

        # 2. Named import + factory call + helper function
        (repo / "routes" / "login.ts").write_text(
            """import { type Request, type Response } from "express";

function afterLogin() {
  return true;
}

export function login() {
  return (req: Request, res: Response) => {
    const email = req.body.email || "";
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${email}'`);
    afterLogin();
    res.json({ ok: true });
  };
}
""",
            encoding="utf-8",
        )

        # 3. Default export anonymous factory function + helper
        (repo / "routes" / "trackOrder.ts").write_text(
            """import { type Request, type Response } from "express";

function sanitizeId(id: string) {
  return id;
}

export default function () {
  return (req: Request, res: Response) => {
    const id = sanitizeId(req.params.id);
    res.json({ id });
  };
}
""",
            encoding="utf-8",
        )

        # 4. CommonJS module.exports factory function + direct member handler (no factory call)
        (repo / "routes" / "legacy.js").write_text(
            """module.exports = function () {
  return (req, res) => {
    res.json({ legacy: true });
  };
};
""",
            encoding="utf-8",
        )
        (repo / "routes" / "catalog.ts").write_text(
            """import { type Request, type Response } from "express";

export const listCatalog = (req: Request, res: Response) => {
  res.json({ items: [] });
};
""",
            encoding="utf-8",
        )

        (repo / "server.ts").write_text(
            """import express from "express";
import * as utils from "./lib/utils";
import * as search from "./routes/search";
import { login } from "./routes/login";
import trackOrder from "./routes/trackOrder";
import * as catalog from "./routes/catalog";
const legacyHandler = require("./routes/legacy");

const app = express();
app.get("/rest/products/search", utils.asyncHandler(search.searchProducts()));
app.post("/rest/user/login", authMiddleware(), login());
app.all("/rest/track-order/:id", trackOrder());
app.get("/rest/catalog", catalog.listCatalog);
app.get("/rest/legacy", legacyHandler());
""",
            encoding="utf-8",
        )
        (repo / "lib").mkdir(parents=True)
        (repo / "lib" / "utils.ts").write_text(
            """export function asyncHandler(fn: any) {
  return (req: any, res: any, next: any) => Promise.resolve(fn(req, res, next)).catch(next);
}
""",
            encoding="utf-8",
        )

        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)

        ep_search = make_endpoint(method="GET", path="/rest/products/search")
        ep_login = make_endpoint(method="POST", path="/rest/user/login")
        ep_track = make_endpoint(method="GET", path="/rest/track-order/{id}")
        ep_catalog = make_endpoint(method="GET", path="/rest/catalog")
        ep_legacy = make_endpoint(method="GET", path="/rest/legacy")

        request = make_shop_analysis_request_with_scope(
            source_repo_path=str(repo),
            source_repository_ref=str(repo),
            testing_mode=TestingMode.WHITEBOX,
        )
        request.target_model.endpoints = [ep_search, ep_login, ep_track, ep_catalog, ep_legacy]
        result = extract_route_bindings(request)
        assert not result.limitations
        assert not result.warnings
        assert len(result.route_binding_artifacts) == 5

        by_ep = {
            art.manifest.metadata["endpoint_id"]: art.manifest.metadata
            for art in result.route_binding_artifacts
        }
        for ep, expected_file, sink_line in [
            (ep_search, "routes/search.ts", 10),
            (ep_login, "routes/login.ts", 10),
            (ep_track, "routes/trackOrder.ts", 9),
            (ep_catalog, "routes/catalog.ts", 4),
            (ep_legacy, "routes/legacy.js", 3),
        ]:
            meta = by_ep[ep.endpoint_id]
            assert meta["file_path"] == expected_file
            assert meta["start_line"] <= sink_line <= meta["end_line"]


def test_django_route_binding_infers_post_method_and_supports_legacy_url(tmp_path: Path) -> None:
    repo = tmp_path / "pygoat_mini"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "views.py").write_text(
        """def sql_lab(request):
    if request.method == "POST":
        q = request.POST.get("q")
        return q
    return "ok"

def cmd_lab(request):
    host = request.POST.get("host")
    return host
""",
        encoding="utf-8",
    )
    (repo / "app" / "urls.py").write_text(
        """from django.urls import path
from django.conf.urls import url
from . import views

urlpatterns = [
    path("sql_lab", views.sql_lab),
    url(r"^cmd_lab$", views.cmd_lab),
]
""",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)
    ep_sql = make_endpoint(method="POST", path="/sql_lab")
    ep_cmd = make_endpoint(method="POST", path="/cmd_lab")
    request = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo),
        source_repository_ref=str(repo),
        testing_mode=TestingMode.WHITEBOX,
    )
    request.target_model.endpoints = [ep_sql, ep_cmd]
    result = extract_route_bindings(request)
    by_ep = {
        art.manifest.metadata["endpoint_id"]: art.manifest.metadata
        for art in result.route_binding_artifacts
    }
    assert ep_sql.endpoint_id in by_ep
    assert ep_cmd.endpoint_id in by_ep
    assert by_ep[ep_sql.endpoint_id]["file_path"] == "app/views.py"
    assert by_ep[ep_cmd.endpoint_id]["file_path"] == "app/views.py"

    # Also verify Source Route Seeding produces POST endpoints for Django POST views
    from websecuritycheck.analysis.route_binding import seed_source_routes

    empty_req = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo),
        source_repository_ref=str(repo),
        testing_mode=TestingMode.WHITEBOX,
    )
    empty_req.target_model.endpoints = []
    seeded = seed_source_routes(empty_req)
    seeded_pairs = {(ep.method, ep.path) for ep in seeded.seeded_endpoints}
    assert ("POST", "/sql_lab") in seeded_pairs
    assert ("POST", "/cmd_lab") in seeded_pairs


def test_express_dvna_factory_mount_and_controller_middleware_binding(tmp_path: Path) -> None:
    repo = tmp_path / "dvna_mini"
    (repo / "routes").mkdir(parents=True)
    (repo / "core").mkdir(parents=True)
    (repo / "core" / "appHandler.js").write_text(
        """module.exports.userSearch = function (req, res) {
  const login = req.body.login;
  return res.json({ login });
};
""",
        encoding="utf-8",
    )
    (repo / "routes" / "app.js").write_text(
        """const router = require('express').Router();
const appHandler = require('../core/appHandler');
const authHandler = require('../core/authHandler');

module.exports = function () {
  router.post('/usersearch', authHandler.isAuthenticated, appHandler.userSearch);
  return router;
};
""",
        encoding="utf-8",
    )
    (repo / "server.js").write_text(
        """const express = require('express');
const app = express();
app.use('/app', require('./routes/app')());
""",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)

    ep = make_endpoint(method="POST", path="/app/usersearch")
    request = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo),
        source_repository_ref=str(repo),
        testing_mode=TestingMode.WHITEBOX,
    )
    request.target_model.endpoints = [ep]
    result = extract_route_bindings(request)
    by_ep = {
        art.manifest.metadata["endpoint_id"]: art.manifest.metadata
        for art in result.route_binding_artifacts
    }
    assert ep.endpoint_id in by_ep
    assert by_ep[ep.endpoint_id]["file_path"] == "core/appHandler.js"


def test_django_wildcard_views_import_resolves_view_span(tmp_path: Path) -> None:
    from websecuritycheck.analysis.route_binding.binder import _scan_repository_routes

    pkg = tmp_path / "introduction"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "urls.py").write_text(
        "from django.urls import path\n"
        "from .views import *\n"
        "urlpatterns = [path('sql_lab', sql_lab, name='sql_lab')]\n",
        encoding="utf-8",
    )
    (pkg / "views.py").write_text(
        "def sql_lab(request):\n"
        "    if request.method == 'POST':\n"
        "        q = request.POST['name']\n"
        "        return q\n",
        encoding="utf-8",
    )
    routes, _, _ = _scan_repository_routes(tmp_path)
    matched = [r for r in routes if r.path_template == "/sql_lab"]
    assert len(matched) == 1
    assert matched[0].file_path == "introduction/views.py"
    assert matched[0].start_line == 1
    assert "POST" in matched[0].methods


def test_benchmark_whitebox_scoring_accepts_orm_query_for_sqli() -> None:
    from scripts._benchmark_common import score_benchmark_whitebox

    res = score_benchmark_whitebox(
        [
            {
                "id": "PG-WB-01",
                "method": "ANY",
                "path_contains": "sql_lab",
                "injection_subtype": "SQL_INJECTION",
            }
        ],
        [],
        observed_records=[
            {
                "kind": "INPUT_SINK",
                "status": "VERIFIED",
                "method": "POST",
                "path": "/sql_lab",
                "parameter": "name",
                "injection_subtype": "ORM_QUERY_INJECTION",
            }
        ],
    )
    assert res["tp"] == 1
    assert res["fn"] == 0
    assert res["fp"] == 0
