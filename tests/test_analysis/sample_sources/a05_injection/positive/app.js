const express = require("express");
const { exec } = require("child_process");
const ejs = require("ejs");

const app = express();

app.get("/sqli", (req, res) => {
  const q = req.query.q;
  db.query(`SELECT * FROM products WHERE name = '${q}'`);
});

app.post("/nosqli", (req, res) => {
  const username = req.body.username;
  usersCollection.findOne({ username });
});

app.get("/cmdi", (req, res) => {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`);
});

app.post("/ssti", (req, res) => {
  const tpl = req.body.template;
  ejs.render(tpl, { user: "guest" });
});

app.post("/eval", (req, res) => {
  const expr = req.body.expr;
  eval(expr);
});

app.get("/xss", (req, res) => {
  const q = req.query.q;
  res.send(`<div>${q}</div>`);
});

app.post("/ejs-unescaped-xss", (req, res) => {
  const name = req.body.name;
  res.send(ejs.render("<h1><%- name %></h1>", { name }));
});

app.get("/crlf", (req, res) => {
  const nextUrl = req.query.next;
  res.setHeader("X-Custom", nextUrl);
  res.redirect(nextUrl);
});

app.get("/dom-xss", (req, res) => {
  const hash = window.location.hash;
  document.getElementById("out").innerHTML = hash;
  sanitizer.bypassSecurityTrustHtml(hash);
});

app.get("/xpath", (req, res) => {
  const user = req.query.user;
  xpath.select(`//user[@name='${user}']`, xmlDoc);
});

app.get("/ldap", (req, res) => {
  const uid = req.query.uid;
  ldapClient.search("dc=lab,dc=local", { filter: `(uid=${uid})` });
});

app.get("/arg-inj", (req, res) => {
  const flag = req.query.flag;
  childProcess.execFile("git", ["log", flag]);
});

app.post("/vm-code-inj", (req, res) => {
  const code = req.body.code;
  vm.runInContext(code, sandbox);
});

app.post("/pug-ssti", (req, res) => {
  const tpl = req.body.tpl;
  pug.compile(tpl)({ user: "guest" });
});

app.get("/prisma-sqli", (req, res) => {
  const name = req.query.name;
  prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);
});
