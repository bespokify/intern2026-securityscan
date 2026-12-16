"""Safe / sanitized A05 endpoints (Negative Controls — Must Yield 0 False Positives)."""

from __future__ import annotations

import html
import subprocess

from fastapi import APIRouter, BackgroundTasks, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..db import LDAP_CLIENT, escape_filter_chars, get_cursor

router = APIRouter(prefix="/safe", tags=["safe"])


@router.get("/sqli")
def safe_sqli(request: Request, q: str = Query("")):
    term = request.query_params.get("q", q)
    cursor = get_cursor()
    rows = cursor.execute(
        "SELECT id, name, price FROM items WHERE name LIKE ?",
        (f"%{term}%",),
    ).fetchall()
    return {"items": [{"id": r[0], "name": r[1], "price": r[2]} for r in rows]}


@router.get("/cmdi")
def safe_cmdi(request: Request, host: str = Query("localhost")):
    target = request.query_params.get("host", host)
    proc = subprocess.run(
        ["echo", "--", target],
        shell=False,
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return {"output": proc.stdout.strip()}


@router.get("/xss", response_class=HTMLResponse)
def safe_xss(request: Request, name: str = Query("guest")):
    safe_name = html.escape(request.query_params.get("name", name))
    return HTMLResponse(f"<html><body><p>Hello {safe_name}</p></body></html>")


@router.post("/jobs")
def safe_background_job(bg: BackgroundTasks):
    bg.add_task(lambda: None)
    return {"queued": True}


@router.get("/crlf")
def safe_crlf(request: Request, next: str = Query("/")):
    val = request.query_params.get("next", next).replace("\r", "").replace("\n", "")
    resp = JSONResponse({"next": val})
    resp.headers["X-Lab-Next"] = val
    return resp


@router.get("/arg")
def safe_arg(request: Request, flag: str = Query("hello")):
    arg = request.query_params.get("flag", flag)
    proc = subprocess.run(
        ["echo", "--", arg],
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return {"output": proc.stdout.strip()}


@router.get("/ldap")
def safe_ldap(request: Request, user: str = Query("alice")):
    uid = escape_filter_chars(request.query_params.get("user", user))
    matches = LDAP_CLIENT.search("dc=lab,dc=local", f"(uid={uid})")
    return {"matches": matches}
