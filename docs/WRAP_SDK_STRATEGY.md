# Wrapping the A05 injection vertical into a tool / SDK

**Status** proposal · **Owner** Duc Dang · **Branch** `feat/wrap-SDK`
**Audience** this project's engineers / contributors

---

## 0. TL;DR

The full **M1 → M2 → M3** injection vertical already works end to end — this
branch ships the container ([`deploy/e2e`](../deploy/e2e)) that proves it,
confirming SQLi + XSS live against the A05 labs and rendering the HTML/PDF
report. But today it only runs through **`examples/run_lab_e2e.py`**, a demo
that hardcodes the lab, imports its planner from the **test suite**, and assumes
a machine with `opengrep` / `sqlmap` / `dalfox` / Chromium already on `PATH`.

A second developer cannot `pip install websecuritycheck` and call it. This doc
proposes wrapping the vertical into the same shape the README already promises
for the passive checks — **one typed call, one structured result** — plus a
**reproducible runtime** (container + CLI), because the vertical depends on
external, version-sensitive binaries.

---

## 1. What exists vs. what's missing

| Piece | Exists? | Where |
|---|---|---|
| M1 recon, M2 opengrep + taint + correlation, hypotheses | ✅ | `src/websecuritycheck/{recon,analysis,hypothesis}`, `pipeline.py` |
| M3 tactic planning + sqlmap/dalfox/nuclei adapters + verifier | ✅ | `src/websecuritycheck/{tactic_planning,validation}`, `mcp_servers/…/validation` |
| HTML/PDF report | ✅ | `examples/lab_report.py` |
| A **typed public entry point** for the vertical | ❌ | only `SecurityChecker` (passive checks) is public |
| **Parametrized** orchestration (target / source / scope / model / categories) | ❌ | hardcoded in `examples/run_lab_e2e.py` |
| A deterministic path **free of `tests/`** | ❌ | planner/author come from `tests/test_tactic_planning/_factories` |
| A **reproducible runtime** carrying the external tools | ⏳ | this branch seeds [`deploy/e2e`](../deploy/e2e) |
| A **CLI** | ❌ | — |

The engine is done. What is missing is the *wrapper*: a public surface, a
parametrized orchestrator, and a runtime that makes the tool-chain reproducible.

---

## 2. Why `run_lab_e2e.py` is a demo, not a product

Four couplings, each one a thing a real caller cannot accept:

1. **Hardcoded target/source/auth** — `LAB_URL`, `LAB_SOURCE`, `AUTH_HEADERS`
   are module constants. The e2e container has to monkeypatch `LAB_URL` to run
   against anything else (see `deploy/e2e/launch_e2e.py`).
2. **Imports from `tests/`** — `FakeTacticAuthor`, `FakePlanner`,
   `reference_tactic_document`, `WSTG_DIR`. An installed package must not import
   the test suite; the deterministic planner has to become product code.
3. **Report renderer lives in `examples/`** — `lab_report.py` renders the
   *public* result but sits outside the package.
4. **External tools + model are implicit** — no capability check, no version
   pins. The first live run hit every one of these (§6).

---

## 3. Target shape — two layers

### Layer A — typed SDK surface (mirror `SecurityChecker`)

```python
from websecuritycheck import InjectionScanner

scanner = InjectionScanner(
    model="openai:gpt-4o",              # or deterministic=True
    scope=["https://app.example.com"],  # required; active traffic
)
report = scanner.scan(
    target="https://app.example.com",
    source="/path/to/repo",             # whitebox; omit for blackbox
    categories=["sqli", "xss", "code", "crlf"],
)

report.status          # confirmed_vulnerable | issues_found | partial | failed
report.findings        # per endpoint: category, verdict, taint flow, live proof
report.not_validated   # categories with no validator/tactic → manual review
report.trace           # M1 / M2 / M3 stage log
report.render_html(path)
report.render_pdf(path)
```

Design rules carried over from `ARCHITECTURE.md`: the **model never sets
status**; the **scope guard runs before every tool call**; **tool output is
untrusted data**; **findings and errors never mix**. One rule is *new and
load-bearing* — see §7: **M3 is active traffic**, so authorization is mandatory,
not advisory.

### Layer B — reproducible runtime + CLI

The vertical needs `opengrep` + `sqlmap` + `dalfox` (+ Chromium for PDF), all
version-sensitive. Ship:

- a **pinned container** — [`deploy/e2e/Dockerfile`](../deploy/e2e/Dockerfile) (this branch);
- a thin **CLI** — `python -m websecuritycheck scan --target … --source … --report …`;
- **`websec doctor`** — asserts each tool is present *and* at a compatible
  version, failing closed with the existing `E_TOOL_UNAVAILABLE` code.

---

## 4. The refactor — what moves where

| From | To | Note |
|---|---|---|
| `examples/run_lab_e2e.py` orchestration | `src/websecuritycheck/vertical/injection.py` (new) | becomes `InjectionScanner.scan()` |
| `tests/test_tactic_planning/_factories` (deterministic author/planner) | `src/websecuritycheck/tactic_planning/deterministic.py` | product, not test fixture |
| `tactics/*.yaml` | *(stay)* | already the source of truth; the deterministic author loads these |
| `examples/lab_report.py` | `src/websecuritycheck/results/report_html.py` | it renders the public result |
| `LAB_URL` / `LAB_SOURCE` / `AUTH_HEADERS` | `scan()` params + `Settings` | parametrized |
| `deploy/e2e/*` | *(this branch)* | the runtime |

`examples/run_lab_e2e.py` then shrinks to a ≤30-line demo that calls the new
public API, and `deploy/e2e/launch_e2e.py` is deleted.

---

## 5. Runtime contract — the lesson the container teaches

1. **Pin tool versions.** opengrep `2.1.0`, dalfox **`2.x`** (the adapter is
   written for the v2 CLI; v3 renamed/removed flags), sqlmap pinned to a tag.
   Record them in one place (`deploy/e2e/Dockerfile` + a versions table) and
   assert them at startup via `doctor`.
2. **Declare ALL Python deps — install the package, don't cherry-pick.** The
   vertical silently produced **0 findings** until `tree-sitter`,
   `tree-sitter-javascript` and `tree-sitter-typescript` were installed: JS/TS
   route-binding fell back to *nothing* with no error. They are in
   `pyproject.toml`; the fix is (a) install the package, and (b) make the JS/TS
   extractor **raise or warn** when the parser import fails instead of returning
   an empty result.
3. **Fail closed and loud.** A missing parser, a missing tool, or a wrong tool
   version must become an `ErrorInfo` with a stable code — never a silent empty
   result. The passive checks already enforce "a run that measured nothing is
   never `passed`"; extend it to "a stage whose analyzer was unavailable is
   *reported*, not skipped."

---

## 6. Evidence from the first live run

Four failures from standing the vertical up in a fresh runtime — each is a
direct argument for a layer above:

| Failure | Symptom | Fixed by |
|---|---|---|
| `tree-sitter*` deps absent | 10 opengrep sinks but **0 hypotheses**, no error | §5.2 declare-all-deps + fail-loud extractor |
| dalfox **v3** vs adapter-for-v2 | every XSS check → `ERROR` | §5.1 version pinning + `doctor` |
| `localhost:4101` hardcoded | target unreachable from the runner's network | §3A parametrized `target` |
| deterministic planner can't derive SQLi hints | SQLi `INCONCLUSIVE` until the LLM planner ran | §3A pluggable planner + documented capability tiers |

The last one is not a bug but a **capability tier** worth naming: the
deterministic planner confirms XSS (dalfox needs no hints) but leaves SQLi
inconclusive; the LLM planner reads the sink (`LIKE '%${q}%'`) and derives the
`injection_prefix` / `suffix` that let sqlmap confirm. The SDK must expose both
and say plainly which one a given result used.

---

## 7. Safety — this vertical is NOT passive

The headers/cookies/tls/cors checks are read-only. **M3 sends sqlmap and dalfox
payloads — active traffic.** The wrap must:

- require a `ScopeApprovalRecord` (already modeled) for any M3 run;
- keep the scope guard in front of **every** tool call;
- require `source` for whitebox and default blackbox **off**;
- never expose a path around the adapter safety rails — `--dump`, `--os-shell`,
  `--risk>1`, stacked queries, OOB callbacks are already blocked in
  `mcp_servers/…/validation`; the public surface must not reintroduce them.

This is the single biggest reason the vertical deserves a *deliberate* wrapper
rather than an exported demo function: the easy API must also be the safe one.

---

## 8. Milestones

Each branches off `dev`, each is independently shippable (per `GIT_FLOW.md`).

| # | Branch | Lands |
|---|---|---|
| 1 | `feat/wrap-SDK` *(this)* | `deploy/e2e` container + README + this strategy |
| 2 | `feat/wrap-deterministic-planner` | move the fake author/planner out of `tests/` into `src/`; load `tactics/*.yaml` |
| 3 | `feat/wrap-report-to-src` | `examples/lab_report.py` → `results/report_html.py` |
| 4 | `feat/wrap-injection-scanner` | `InjectionScanner.scan()` typed API; `run_lab_e2e.py` becomes a thin demo |
| 5 | `feat/wrap-cli-doctor` | `python -m websecuritycheck` CLI + `doctor` with version asserts |
| 6 | `feat/wrap-blackbox` | optional: blackbox (canary) path with no source |

---

## 9. Open questions

- **Public name**: a parallel `InjectionScanner`, or fold into
  `SecurityChecker.scan_injection()`? (one surface vs. two)
- **Container distribution**: publish an image, or build-from-repo only?
- **Pin sqlmap** to which tag? (the seed Dockerfile floats `master` — must pin)
- **CVE / nuclei vertical**: in scope for the same wrap, or a separate one?
- **Model providers in the wrap**: OpenAI only, or gemini / anthropic / bedrock
  too? (`engine/models.py` already abstracts the `"provider:model-id"` string.)
