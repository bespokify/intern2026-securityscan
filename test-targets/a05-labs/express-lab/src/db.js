"use strict";

const initSqlJs = require("sql.js");

let sqlDb = null;

async function initDatabases() {
  const SQL = await initSqlJs();
  sqlDb = new SQL.Database();
  sqlDb.run(`
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
    INSERT INTO products (id, name, price) VALUES
      (1, 'Apple Juice', 2.99),
      (2, 'Orange Juice', 3.49),
      (3, 'Lemonade', 1.99);
    CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, event TEXT);
    INSERT INTO audit_logs (id, event) VALUES
      (1, 'login_success'),
      (2, 'export_report');
  `);
}

const db = {
  query(sql, params) {
    if (!sqlDb) {
      throw new Error("SQLite database not initialized");
    }
    const stmt = sqlDb.prepare(sql);
    if (Array.isArray(params) && params.length > 0) {
      stmt.bind(params);
    }
    const rows = [];
    while (stmt.step()) {
      rows.push(stmt.getAsObject());
    }
    stmt.free();
    return rows;
  },
};

const USERS = [
  { _id: "1", username: "admin", role: "admin" },
  { _id: "2", username: "guest", role: "user" },
];

// Lightweight in-memory Mongo-compatible collection wrapper.
const usersCollection = {
  findOne(filter) {
    if (!filter || typeof filter !== "object") {
      return null;
    }
    if (typeof filter.$where === "string") {
      return USERS.find((u) => u.username === filter.$where) || null;
    }
    const target = filter.username;
    if (target && typeof target === "object" && "$ne" in target) {
      return USERS.find((u) => u.username !== target.$ne) || null;
    }
    return USERS.find((u) => u.username === target) || null;
  },
};

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeLDAP(value) {
  return String(value || "").replace(/[\\*()\0]/g, "");
}

const ldapClient = {
  search(_base, opts, cb) {
    const filter = (opts && opts.filter) || "";
    const matched = USERS.filter((u) => filter.includes(u.username) || filter.includes("*"));
    if (typeof cb === "function") {
      cb(null, matched);
    }
    return matched;
  },
};

module.exports = {
  initDatabases,
  db,
  usersCollection,
  escapeHtml,
  escapeLDAP,
  ldapClient,
};
