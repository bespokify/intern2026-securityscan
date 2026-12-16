"use strict";

const express = require("express");
const { exec, execFile } = require("child_process");
const ejs = require("ejs");
const { db, usersCollection, escapeHtml, escapeLDAP, ldapClient } = require("../db");

const router = express.Router();
const DEMO_TOKEN = "Bearer lab-demo-token";

function handleReflectedSearch(req, res) {
  const q = req.query.q || "";
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<html><body><h1>Search</h1><div>${q}</div></body></html>`);
}

// ---------------------------------------------------------------------------
// POSITIVE CONTROLS (Intentionally Vulnerable A05 Endpoints)
// ---------------------------------------------------------------------------

// 1. SQL Injection
router.get("/products", (req, res) => {
  const q = req.query.q || "";
  try {
    const rows = db.query(`SELECT id, name, price FROM products WHERE name LIKE '%${q}%'`);
    res.json({ items: rows });
  } catch (err) {
    res.status(500).json({ error: String(err.message || err) });
  }
});

// 2. NoSQL Injection (object filter)
router.post("/users/find", (req, res) => {
  const username = req.body.username;
  const user = usersCollection.findOne({ username });
  res.json({ user: user || null });
});

// 3. OS Command Injection
router.get("/ping", (req, res) => {
  const host = req.query.host || "localhost";
  exec(`echo ${host}`, { timeout: 2000 }, (err, stdout) => {
    if (err) {
      res.status(500).json({ error: "command failed" });
      return;
    }
    res.json({ output: stdout.trim() });
  });
});

// 4. Server-Side Template Injection (SSTI)
router.post("/render", (req, res) => {
  const tpl = req.body.template || "Hello";
  try {
    const rendered = ejs.render(tpl, { user: "guest" });
    res.json({ rendered });
  } catch (err) {
    res.status(400).json({ error: String(err.message || err) });
  }
});

// 5. Code Injection (eval)
router.post("/calc", (req, res) => {
  const expr = req.body.expr || "1+1";
  try {
    const result = eval(expr);
    res.json({ result });
  } catch (err) {
    res.status(400).json({ error: String(err.message || err) });
  }
});

// 6. Reflected XSS (named controller)
router.get("/search", handleReflectedSearch);

// 7. Authenticated SQLi (requires Bearer token; verifies M1 ReconAuthConfig)
router.get("/admin/audit", (req, res) => {
  if (req.headers.authorization !== DEMO_TOKEN) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const q = req.query.q || "";
  try {
    const rows = db.query(`SELECT id, event FROM audit_logs WHERE event LIKE '%${q}%'`);
    res.json({ logs: rows });
  } catch (err) {
    res.status(500).json({ error: String(err.message || err) });
  }
});

// 8. CRLF Injection
router.get("/redirect", (req, res) => {
  const nextUrl = req.query.next || "/";
  try {
    res.setHeader("X-Lab-Next", nextUrl);
    res.json({ redirected: nextUrl });
  } catch (err) {
    res.status(400).json({ error: String(err.message || err) });
  }
});

// 9. Argument Injection (execFile without "--" option terminator)
router.get("/grep", (req, res) => {
  const flag = req.query.flag || "hello";
  execFile("echo", [flag], { timeout: 2000 }, (err, stdout) => {
    if (err) {
      res.status(500).json({ error: "command failed" });
      return;
    }
    res.json({ output: stdout.trim() });
  });
});

// 10. LDAP Injection
router.get("/ldap", (req, res) => {
  const user = req.query.user || "guest";
  ldapClient.search("dc=lab,dc=local", { filter: `(uid=${user})` }, (err, entries) => {
    if (err) {
      res.status(500).json({ error: "ldap error" });
      return;
    }
    res.json({ matches: entries });
  });
});

// ---------------------------------------------------------------------------
// NEGATIVE CONTROLS (Safe / Sanitized Endpoints — Must Yield 0 False Positives)
// ---------------------------------------------------------------------------

router.get("/safe/products", (req, res) => {
  const id = parseInt(req.query.id || "1", 10);
  const rows = db.query("SELECT id, name, price FROM products WHERE id = ?", [id]);
  res.json({ items: rows });
});

router.post("/safe/users", (req, res) => {
  const username = String(req.body.username || "");
  const user = usersCollection.findOne({ username });
  res.json({ user: user || null });
});

router.post("/safe/render", (req, res) => {
  const name = String(req.body.name || "guest");
  const html = ejs.render("<h1><%= name %></h1>", { name });
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(html);
});

router.get("/safe/search", (req, res) => {
  const safe = escapeHtml(req.query.q || "");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<html><body><div>${safe}</div></body></html>`);
});

router.get("/safe/json", (req, res) => {
  const q = req.query.q || "";
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.send(JSON.stringify({ q }));
});

router.get("/safe/redirect", (req, res) => {
  const nextUrl = (req.query.next || "/").replace(/[\r\n]/g, "");
  res.setHeader("X-Lab-Next", nextUrl);
  res.json({ redirected: nextUrl });
});

router.get("/safe/grep", (req, res) => {
  const flag = req.query.flag || "hello";
  execFile("echo", ["--", flag], { timeout: 2000 }, (err, stdout) => {
    if (err) {
      res.status(500).json({ error: "command failed" });
      return;
    }
    res.json({ output: stdout.trim() });
  });
});

router.get("/safe/ldap", (req, res) => {
  const user = escapeLDAP(req.query.user || "guest");
  ldapClient.search("dc=lab,dc=local", { filter: `(uid=${user})` }, (err, entries) => {
    if (err) {
      res.status(500).json({ error: "ldap error" });
      return;
    }
    res.json({ matches: entries });
  });
});

module.exports = router;
