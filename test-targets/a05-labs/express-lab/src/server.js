"use strict";

const express = require("express");
const { initDatabases } = require("./db");
const apiRouter = require("./routes/api");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

const OPENAPI_DOC = {
  openapi: "3.0.3",
  info: { title: "A05 Express Lab", version: "1.0.0" },
  paths: {
    "/api/v1/products": {
      get: {
        parameters: [{ name: "q", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/users/find": {
      post: {
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { username: { type: "string" } },
              },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/ping": {
      get: {
        parameters: [{ name: "host", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/render": {
      post: {
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { template: { type: "string" } },
              },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/calc": {
      post: {
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { expr: { type: "string" } },
              },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/search": {
      get: {
        parameters: [{ name: "q", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/admin/audit": {
      get: {
        parameters: [{ name: "q", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/products": {
      get: {
        parameters: [{ name: "id", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/users": {
      post: {
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { username: { type: "string" } },
              },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/render": {
      post: {
        requestBody: {
          content: {
            "application/json": {
              schema: {
                type: "object",
                properties: { name: { type: "string" } },
              },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/search": {
      get: {
        parameters: [{ name: "q", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/json": {
      get: {
        parameters: [{ name: "q", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/redirect": {
      get: {
        parameters: [{ name: "next", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/grep": {
      get: {
        parameters: [{ name: "flag", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/ldap": {
      get: {
        parameters: [{ name: "user", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/redirect": {
      get: {
        parameters: [{ name: "next", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/grep": {
      get: {
        parameters: [{ name: "flag", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/api/v1/safe/ldap": {
      get: {
        parameters: [{ name: "user", in: "query", schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
  },
};

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.get("/openapi.json", (_req, res) => {
  res.json(OPENAPI_DOC);
});

app.get("/", (_req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html>
  <head><title>A05 Express Lab</title></head>
  <body>
    <h1>A05 Express Lab</h1>
    <form action="/api/v1/search" method="GET">
      <input name="q" placeholder="Search..." />
      <button type="submit">Search</button>
    </form>
    <a href="/api/v1/products?q=Apple">Products</a>
    <a href="/dom#hello">DOM XSS Page</a>
  </body>
</html>`);
});

app.get("/dom", (_req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html>
  <head><title>DOM Lab</title></head>
  <body>
    <div id="out"></div>
    <script>
      const raw = decodeURIComponent(window.location.hash.slice(1));
      document.getElementById("out").innerHTML = raw;
    </script>
  </body>
</html>`);
});

app.use("/api/v1", apiRouter);

const PORT = Number(process.env.PORT || 4101);
initDatabases()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log(`a05-express-lab listening on 0.0.0.0:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("Failed to initialize database:", err);
    process.exit(1);
  });
