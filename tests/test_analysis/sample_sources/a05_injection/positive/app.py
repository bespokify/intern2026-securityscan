import os
from flask import Flask, Markup, render_template_string, request

app = Flask(__name__)


@app.route("/sqli")
def sqli():
    q = request.args.get("q")
    cursor.execute(f"SELECT * FROM users WHERE name = '{q}'")


@app.route("/orm")
def orm():
    order = request.args.get("order")
    queryset.raw(f"SELECT * FROM items ORDER BY {order}")


@app.route("/nosqli", methods=["POST"])
def nosqli():
    payload = request.get_json()
    collection.find(payload)


@app.route("/cmdi")
def cmdi():
    host = request.args.get("host")
    os.system(f"ping -c 1 {host}")


@app.route("/ssti")
def ssti():
    tpl = request.args.get("tpl")
    return render_template_string(tpl)


@app.route("/ldap")
def ldap_search():
    uid = request.args.get("uid")
    ldap_conn.search("dc=lab,dc=local", f"(uid={uid})")


@app.route("/xpath")
def xpath_search():
    uid = request.args.get("uid")
    xml_tree.xpath(f"//user[@id='{uid}']")


@app.route("/eval")
def code_eval():
    expr = request.args.get("expr")
    return str(eval(expr))


@app.route("/xss")
def xss():
    name = request.args.get("name")
    return Markup(f"<p>{name}</p>")
