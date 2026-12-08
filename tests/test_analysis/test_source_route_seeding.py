"""Unit tests for opt-in Source Route Seeding (SRS) and AST handler parameter extraction."""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import pytest

from test_analysis.fixtures import make_endpoint, make_evidence_record, make_scope_rules
from websecuritycheck.analysis import extract_input_candidates, seed_source_routes
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
from websecuritycheck.domain.enums import DiscoverySource, InputLocation, TestingMode
from websecuritycheck.domain.models import TargetModel


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="m2_srs_") as td:
        yield Path(td).resolve()


def _git_init(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)


def test_seed_source_routes_adds_uncrawled_express_and_python_routes_without_duplicates(
    tmp_path: Path,
) -> None:
    (tmp_path / "server.js").write_text(
        """const express = require("express");
const app = express();
app.get("/api/users/:id", (req, res) => {
  res.send(req.params.id);
});
app.post("/rest/user/login", (req, res) => {
  const email = req.body.email;
  const q = req.query.redirect;
  res.json({ email, q });
});
""",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        """from fastapi import FastAPI, Query
app = FastAPI()

@app.get("/py/items/{item_id}")
def get_item(item_id: str, filter_by: str = Query(...)):
    return {"id": item_id, "filter": filter_by}
""",
        encoding="utf-8",
    )
    _git_init(tmp_path)

    evd = make_evidence_record("EVD-001")
    existing_ep = make_endpoint(
        path="/api/users/{userId}",
        method="GET",
        discovery_sources=[DiscoverySource.HTTP_OBSERVATION],
        evidence_refs=["EVD-001"],
    )
    req = Module2AnalysisRequest(
        target_model=TargetModel(
            target_id="TGT-001",
            assessment_id="ASM-001",
            last_updated=evd.captured_at,
            scope_rules=make_scope_rules(
                testing_mode=TestingMode.WHITEBOX,
                source_repository_ref=str(tmp_path),
            ),
            endpoints=[existing_ep],
        ),
        evidence_records=[evd],
        source_repo_path=str(tmp_path),
    )

    res = seed_source_routes(req)
    assert len(res.seeded_endpoints) == 2
    seeded_by_path = {(ep.method, ep.path): ep for ep in res.seeded_endpoints}
    assert ("GET", "/api/users/{id}") not in seeded_by_path
    assert ("POST", "/rest/user/login") in seeded_by_path
    assert ("GET", "/py/items/{item_id}") in seeded_by_path

    login_ep = seeded_by_path[("POST", "/rest/user/login")]
    assert login_ep.discovery_sources == [DiscoverySource.SOURCE_CODE]
    assert login_ep.runtime_observed is False
    login_params = {(p.location, p.name) for p in login_ep.observed_parameters}
    assert (InputLocation.JSON_BODY, "email") in login_params
    assert (InputLocation.QUERY, "redirect") in login_params

    py_ep = seeded_by_path[("GET", "/py/items/{item_id}")]
    py_params = {(p.location, p.name) for p in py_ep.observed_parameters}
    assert (InputLocation.PATH, "item_id") in py_params
    assert (InputLocation.QUERY, "filter_by") in py_params

    # Input extraction grounds all seeded parameters cleanly
    inp_res = extract_input_candidates(res.seeded_request)
    extracted = {(i.endpoint_id, i.location, i.parameter_name) for i in inp_res.inputs}
    assert (login_ep.endpoint_id, InputLocation.JSON_BODY, "email") in extracted
    assert (py_ep.endpoint_id, InputLocation.QUERY, "filter_by") in extracted

    # Idempotency: second call adds 0 endpoints and 0 evidence records
    res_again = seed_source_routes(res.seeded_request)
    assert res_again.seeded_endpoints == ()
    assert res_again.analysis_evidence_records == ()
    assert len(res_again.seeded_request.target_model.endpoints) == 3


def test_seed_source_routes_fails_closed_in_blackbox_or_missing_repo() -> None:
    evd = make_evidence_record("EVD-001")
    req_bb = Module2AnalysisRequest(
        target_model=TargetModel(
            target_id="TGT-001",
            assessment_id="ASM-001",
            last_updated=evd.captured_at,
            scope_rules=make_scope_rules(testing_mode=TestingMode.BLACKBOX),
            endpoints=[],
        ),
        evidence_records=[evd],
        source_repo_path=None,
    )
    res = seed_source_routes(req_bb)
    assert res.seeded_endpoints == ()
    assert res.seeded_request == req_bb
    assert res.limitations
