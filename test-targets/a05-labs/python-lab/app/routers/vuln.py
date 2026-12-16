"""Intentionally vulnerable A05 endpoints (Positive Controls) for Python Lab."""

from __future__ import annotations

import subprocess
from typing import Any

import jinja2
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from ..db import COLLECTION, LDAP_CLIENT, XML_TREE, get_cursor

router = APIRouter(prefix="/vuln", tags=["vulnerable"])


class UserFilter(BaseModel):
    username: Any


@router.get("/sqli")
def sqli(request: Request, q: str = Query("")):
    term = request.query_params.get("q", q)
    cursor = get_cursor()
    sql = f"SELECT id, name, price FROM items WHERE name LIKE '%{term}%'"
    rows = cursor.execute(sql).fetchall()
    return {"items": [{"id": r[0], "name": r[1], "price": r[2]} for r in rows]}


@router.post("/nosqli")
async def nosqli(request: Request, body: UserFilter):
    _ = body
    payload = await request.json()
    username = payload["username"]
    docs = COLLECTION.find({"username": username})
    return {"users": docs}


@router.get("/cmdi")
def cmdi(request: Request, host: str = Query("localhost")):
    target = request.query_params.get("host", host)
    proc = subprocess.run(
        f"echo {target}",
        shell=True,
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return {"output": proc.stdout.strip()}


@router.get("/ssti")
def ssti(request: Request, tpl: str = Query("Hello")):
    raw_tpl = request.query_params.get("tpl", tpl)
    rendered = jinja2.Template(raw_tpl).render(user="guest")
    return {"rendered": rendered}


@router.get("/xpath")
def xpath_search(request: Request, uid: str = Query("1")):
    user_id = request.query_params.get("uid", uid)
    matches = XML_TREE.xpath(f"//user[@id='{user_id}']/name/text()")
    return {"matches": [str(m) for m in matches]}


@router.get("/eval")
def code_eval(request: Request, expr: str = Query("1+1")):
    raw_expr = request.query_params.get("expr", expr)
    return {"result": str(eval(raw_expr))}


@router.get("/xss", response_class=HTMLResponse)
def xss(request: Request, name: str = Query("guest")):
    user_name = request.query_params.get("name", name)
    return HTMLResponse(f"<html><body><p>Hello {user_name}</p></body></html>")


@router.get("/crlf")
def crlf(request: Request, next: str = Query("/")):
    val = request.query_params.get("next", next)
    resp = JSONResponse({"next": val})
    resp.headers["X-Lab-Next"] = val
    return resp


@router.get("/arg")
def argument_injection(request: Request, flag: str = Query("hello")):
    arg = request.query_params.get("flag", flag)
    proc = subprocess.run(
        ["echo", arg],
        capture_output=True,
        text=True,
        timeout=2,
        check=False,
    )
    return {"output": proc.stdout.strip()}


@router.get("/ldap")
def ldap_search(request: Request, user: str = Query("alice")):
    uid = request.query_params.get("user", user)
    matches = LDAP_CLIENT.search("dc=lab,dc=local", f"(uid={uid})")
    return {"matches": matches}
