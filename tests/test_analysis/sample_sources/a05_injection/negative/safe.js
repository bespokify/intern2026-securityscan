const express = require("express");
const ejs = require("ejs");

const app = express();

app.get("/sqli-safe", (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.query("SELECT * FROM products WHERE id = ?", [id]);
});

app.post("/nosqli-safe", (req, res) => {
  const username = String(req.body.username);
  usersCollection.findOne({ username });
});

app.post("/ssti-safe", (req, res) => {
  const name = req.body.name;
  ejs.render("<h1><%= name %></h1>", { name });
});

app.get("/xss-safe", (req, res) => {
  const safe = escapeHtml(req.query.q);
  res.send(`<div>${safe}</div>`);
});

app.get("/json-safe", (req, res) => {
  const q = req.query.q;
  res.send(JSON.stringify({ q }));
});

app.post("/ejs-escaped-safe", (req, res) => {
  const name = String(req.body.name || "guest");
  res.send(ejs.render("<h1><%= name %></h1>", { name }));
});

app.post("/sequelize-orm-safe", async (req, res) => {
  const user = await UserModel.findOne({ where: { email: req.body.email } });
  const items = await ItemModel.find({ where: { category: req.query.cat } });
  res.json({ user, items });
});

app.get("/crlf-safe", (req, res) => {
  const cleaned = String(req.query.next || "").replace(/[\r\n]/g, "");
  res.setHeader("X-Custom", cleaned);
  res.setHeader("Content-Type", "application/json");
  res.redirect("/dashboard");
});

app.get("/dom-safe", () => {
  const hash = window.location.hash;
  document.getElementById("out").textContent = hash;
});

app.get("/arg-safe", (req, res) => {
  const ref = req.query.ref;
  childProcess.execFile("git", ["show", "--", ref]);
});

app.get("/ldap-safe", (req, res) => {
  const uid = escapeLDAP(req.query.uid);
  ldapClient.search("dc=lab,dc=local", { filter: `(uid=${uid})` });
});
