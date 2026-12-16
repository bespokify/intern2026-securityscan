"""Entrypoint for A05 Python Lab (FastAPI with mounted APIRouters)."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from .routers import safe, vuln

app = FastAPI(title="A05 Python Lab", version="1.0.0")
app.include_router(vuln.router, prefix="/v1")
app.include_router(safe.router, prefix="/v1")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        """<!doctype html>
<html>
  <head><title>A05 Python Lab</title></head>
  <body>
    <h1>A05 Python Lab</h1>
    <form action="/v1/vuln/xss" method="GET">
      <input name="name" placeholder="Name..." />
      <button type="submit">Greet</button>
    </form>
    <a href="/v1/vuln/sqli?q=Widget">Items</a>
    <a href="/openapi.json">OpenAPI Spec</a>
  </body>
</html>"""
    )
