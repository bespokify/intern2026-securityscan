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
