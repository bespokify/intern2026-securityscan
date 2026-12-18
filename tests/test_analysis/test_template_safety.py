"""Unit tests for template unescaped-sink safety gate (EJS <%- and Django |safe)."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.ast_taint.template_safety import check_template_render_safety


def test_ejs_unescaped_allows_sink_while_escaped_and_traversal_fail_safe(tmp_path: Path) -> None:
    (tmp_path / "views" / "app").mkdir(parents=True)
    (tmp_path / "views" / "app" / "products.ejs").write_text(
        "<h2>Results for <%- output.searchTerm %></h2>", encoding="utf-8"
    )
    (tmp_path / "views" / "app" / "safe.ejs").write_text(
        "<h2>Results for <%= output.searchTerm %></h2>", encoding="utf-8"
    )
    (tmp_path / "routes.js").write_text(
        "function a(req, res) { res.render('app/products', { output: req.body.name }); }\n"
        "function b(req, res) { res.render('app/safe', { output: req.body.name }); }\n"
        "function c(req, res) { res.render('../../etc/passwd', { output: req.body.name }); }\n"
        "function d(req, res) { res.send(req.query.q); }\n",
        encoding="utf-8",
    )
    assert check_template_render_safety(tmp_path, "routes.js", 1) == (False, None)
    assert check_template_render_safety(tmp_path, "routes.js", 2) == (
        True,
        "SAFE_ESCAPED_TEMPLATE",
    )
    assert check_template_render_safety(tmp_path, "routes.js", 3) == (
        True,
        "SAFE_ESCAPED_TEMPLATE",
    )
    assert check_template_render_safety(tmp_path, "routes.js", 4) == (False, None)


def test_django_render_safe_filter_and_autoescape_off_vs_default_escaped(tmp_path: Path) -> None:
    tpl_dir = tmp_path / "introduction" / "templates" / "Lab" / "XSS"
    tpl_dir.mkdir(parents=True)
    (tpl_dir / "xss_lab.html").write_text("<div>{{ query|safe }}</div>", encoding="utf-8")
    (tpl_dir / "autoescape_off.html").write_text(
        "{% autoescape off %}<div>{{ query }}</div>{% endautoescape %}", encoding="utf-8"
    )
    (tpl_dir / "clean.html").write_text("<div>{{ query }}</div>", encoding="utf-8")
    (tmp_path / "introduction" / "views.py").write_text(
        "def v1(request):\n"
        "    return render(request, 'Lab/XSS/xss_lab.html', {'query': request.GET.get('q')})\n"
        "def v2(request):\n"
        "    return render(request, 'Lab/XSS/autoescape_off.html', "
        "{'query': request.GET.get('q')})\n"
        "def v3(request):\n"
        "    return render(request, 'Lab/XSS/clean.html', {'query': request.GET.get('q')})\n",
        encoding="utf-8",
    )
    assert check_template_render_safety(tmp_path, "introduction/views.py", 2) == (False, None)
    assert check_template_render_safety(tmp_path, "introduction/views.py", 4) == (False, None)
    assert check_template_render_safety(tmp_path, "introduction/views.py", 6) == (
        True,
        "SAFE_ESCAPED_TEMPLATE",
    )


def test_multiline_focus_line_dynamic_template_and_self_request_fail_closed(tmp_path: Path) -> None:
    tpl_dir = tmp_path / "templates"
    tpl_dir.mkdir()
    (tpl_dir / "clean.html").write_text("<p>{{ name }}</p>", encoding="utf-8")
    (tmp_path / "views.py").write_text(
        "def multi(request):\n"
        "    return render(\n"
        "        request,\n"
        "        'clean.html',\n"
        "        {'name': request.GET.get('q')},\n"
        "    )\n"
        "def cbv(self):\n"
        "    return render(self.request, 'clean.html', {'name': self.request.GET.get('q')})\n"
        "def dyn(request, tpl_var):\n"
        "    return render(request, tpl_var, {'name': request.GET.get('q')})\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        "function dynJs(req, res, viewName) {\n"
        "  return res.render(\n"
        "    viewName,\n"
        "    { q: req.body.q }\n"
        "  );\n"
        "}\n",
        encoding="utf-8",
    )
    # Opengrep focus-metavariable points to context line 5 (multi-line render call).
    assert check_template_render_safety(tmp_path, "views.py", 5) == (True, "SAFE_ESCAPED_TEMPLATE")
    assert check_template_render_safety(tmp_path, "views.py", 8) == (True, "SAFE_ESCAPED_TEMPLATE")
    assert check_template_render_safety(tmp_path, "views.py", 10) == (True, "SAFE_ESCAPED_TEMPLATE")
    assert check_template_render_safety(tmp_path, "app.js", 4) == (True, "SAFE_ESCAPED_TEMPLATE")

