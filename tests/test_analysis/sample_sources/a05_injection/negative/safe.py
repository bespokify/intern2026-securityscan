import html
import shlex
import subprocess
from flask import Flask, Markup, render_template, request

app = Flask(__name__)


@app.route("/sqli-safe")
def sqli_safe():
    q = request.args.get("q")
    cursor.execute("SELECT * FROM users WHERE name = %s", (q,))


@app.route("/nosqli-safe")
def nosqli_safe():
    uid = ObjectId(request.args.get("id"))
    collection.find_one({"_id": uid})


@app.route("/cmdi-safe")
def cmdi_safe():
    host = shlex.quote(request.args.get("host"))
    subprocess.run(["ping", "-c", "1", host], shell=False)


@app.route("/ssti-safe")
def ssti_safe():
    name = request.args.get("name")
    return render_template("hello.html", name=name)


@app.route("/ldap-safe")
def ldap_safe():
    uid = escape_filter_chars(request.args.get("uid"))
    ldap_conn.search("dc=lab,dc=local", f"(uid={uid})")


@app.route("/xss-safe")
def xss_safe():
    safe = html.escape(request.args.get("name"))
    return Markup(f"<p>{safe}</p>")


@app.route("/crlf-safe")
def crlf_safe():
    clean = request.args.get("next", "").replace("\r", "").replace("\n", "")
    resp = make_response("ok")
    resp.headers["X-Next"] = clean
    resp.headers["Content-Type"] = "text/plain"
    return redirect("/home")


@app.route("/arg-safe")
def arg_safe():
    ref = request.args.get("ref")
    subprocess.run(["git", "show", "--", ref], shell=False)


@app.route("/django-safe")
def django_safe():
    name = request.GET.get("name")
    queryset.raw("SELECT * FROM items WHERE name = %s", [name])
    return format_html("<p>{}</p>", name)
