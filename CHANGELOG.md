# Changelog

All notable changes to the EASM_RED design are recorded here.

## Unreleased

### Design — the threat-landscape reader (2026-12-14)

§4.1 gains a second enrichment input and D30 records why. `reference/intel/`
reads public threat feeds with a fixed request table that carries no estate
fact, drops feed free text at the connector, and builds a weekly brief from
template sentences. A quarterly calibration file format proposes base rates
with their sources and never applies a weight; §7 is unchanged. Everything
runs on a synthetic feed (`tests/intel.test.mjs`); nothing here calls a live
service.

### Tooling — a C4 model for the status map (2026-11-26)

No change to the design or the engine. `docs/c4.json` describes this repo as
containers (the mock console, the reference engine, the console data build,
the session CVE guard, CI, the synthetic estate, the design documents) for the
owner's status map; `tests/c4.test.mjs` fails when a file, workflow or script it
names changes.

### Tooling — cve.now lookups for sessions (2026-11-25)

No change to the design or the engine. Sessions working on this repo can
query the public cve.now vulnerability feed (CVE List, GitHub advisories,
OSV, NVD, EUVD, CISA KEV, EPSS and Exploit-DB merged) through its MCP server.

- **`.mcp.json`** names `https://mcp.cve.now/mcp` (no credential). Claude Code
  still asks each person before it starts the server; nothing pre-approves it.
- **`.claude/hooks/cve-now-guard.mjs`**, wired in `.claude/settings.json`, is
  an allowlist at every level: `execute` may run only `entities.get`,
  `entities.search`, `entities.list`, `feed.read`, `rankings.list` and
  `rankings.get`, each with only its own schema's keys (`entities.get` loses
  `version`); `search` only in its discovery shape. Values are strings,
  booleans, integers for `limit`/`offset`, or lists of at most five strings
  (one package at a time). Strings are NFKC-normalised and percent-decoded,
  then refused when they carry `affects:`, `name@version`, a version
  constraint, a three-part or `v`-prefixed version, a pinned coordinate, a
  query string, a package list (a comma in a name field, two `package:` terms,
  more than five names in one call) or a pasted file. The API's range filters
  (`cvss:>=9`, `epss:>=0.5`, `published:>=2026-10-01`, `date:30d`) are checked
  against a grammar per key, so a version cannot hide inside one. A bare
  two-part number (`OpenSSL 3.0`) is allowed on purpose. `stack.check`, `feedback.send` and the
  deprecated tools are refused. Input it cannot read, a crash, a timeout
  (`onFailure: block`) or a guard that cannot start blocks the call.

### Revision 2.3 — the engine is pinnable (2026-11-24)

`reference/engine.mjs` can now be vendored by a downstream deployment and
checked byte for byte. The scoring itself is unchanged: the engine is the
revision 2.2 engine (likelihood × impact, entity-bound reasoning, adversary
relevance, ΔR attribution), and every worked-example number is as before.

- **`reference/ENGINE_SHA256`** records the sha256 of `reference/engine.mjs`.
  A test hashes the file and fails on a mismatch: an engine change bumps the
  CHANGELOG revision and this hash in the same commit.
- **README "How to pin the engine"**: copy the file at a commit, record the
  commit SHA and the CHANGELOG revision, verify the hash; switch to a tag
  once one is cut.

### Revision 2.2 — the Threat Debt view (2026-09-28)

The author's dashboard concept — exposure read as *threat debt*, the product
of business impact × adversary relevance × residual defensive gap summed over
paths — restated in the revision-2 model's own terms so every number is
computed (`PLAN.md` §6.4; decisions D27–D29).

- **Threat debt is R(G) under a leadership name**, not a second score (D27):
  summed over jewels' most-likely routes on the pessimistic band, never over
  enumerated or validated-only paths.
- **Adversary relevance** is new: a bounded `relevance(e) ∈ [0.5, 1]` term
  inside `threat(e)`, unknown = 1.0, never applied to a known-exploited step
  (D28; `PLAN.md` §7.1; an enrichment table, §4.1, not a feed family;
  `BUILD_PLAN.md` WP-B6). Every existing worked-example number is unchanged.
- **Attribution by ΔR** (D29): `debtByClass` (per edge class + *unverified
  controls*, the stale-evidence gap; overlapping, never totalled) and
  `debtByControl` (held down per control type; a stale control holds down 0
  and reports what re-verification would buy). Weekly **movement** (added /
  retired on verified closure / reclassified) reconciles to the index.
- `operating-model.html` — new **Threat debt** tab: index and weekly change,
  critical systems reachable, debt retired this period, debt with a fix in
  flight; the index over stacked movement; how the index is calculated;
  where the debt comes from; what is holding it down; break the route,
  retire the debt. Jargon-free (tested). `tests/` 25 → 32, each new rule
  seen to fail under a mutation.

### Revision 2.1 — author's rulings (2026-09-26)

- **Build vs buy is neutral** (D25, supersedes D19's buy-and-extend default):
  `PLAN.md` §1.4 now compares build / buy / buy-and-extend with one rubric.
- **SOC stance confirmed** (D26): validation stays deconflicted, not covert.
- **README one-page brief** — the value in one screen; its numbers are pinned
  to the engine by a test.
- **Executive view** leads with the share of findings needing action (13%);
  the unproven half is framed as a visibility decision to fund, tied to
  decision 3.

### Revision 2 — adversarial review (2026-09-26)

A five-role panel (adversary emulation, risk quantification, AI/platform
security, SOC/delivery, CISO/governance) attacked revision 1. Every finding and
its evidence is tabled in `docs/PLAN.md` §0; superseding decisions are D12–D24.

#### Changed
- **Scoring** — likelihood × impact replaces the additive Path Risk Score:
  step likelihood from a single threat term (KEV / PoC / EPSS percentile),
  effort and compensating controls; route likelihood is the product of steps
  (hardest step governs); order-of-magnitude impact weights. Revision 1's
  worked example could not be produced by its own formulas; the new one is
  computed and tested.
- **Reasoning** — entity-bound facts and a monotonic fixpoint replace the
  global capability set; assumed-breach sources; config/trust/network edges;
  a fifth feed family (network and segmentation policy).
- **Choke points** — remediation *actions* ranked by risk removed per unit
  effort, greedily on the residual graph, replace node leverage (which
  credited a patch with paths it does not cut).
- **Unknowns** — widen a pessimistic/optimistic band and drive a validate-next
  queue; confidence no longer discounts a score.
- **Findings** — "safe to ignore" is gone: on-route / floor /
  deferred-covered / deferred-unproven, with a residual floor for KEV,
  control-plane and compliance-scope findings.
- **Autonomy** — two axes (target interaction T0–T4, workflow write W0–W3),
  enforced by an external default-deny policy point, per-rung credentials and
  egress locks; numeric default gates; automatic demotion; kill switch at
  every level. T4 never uses a gained foothold.
- **Value tiers** renamed V0–V3; control-plane assets critical by policy;
  tier ratchet.
- `docs/BUILD_PLAN.md` — platform-security milestone before any real data,
  MVP slice, evaluation harness (gold set, shadow mode, injection corpus),
  estimates, pilot and a build-vs-buy checkpoint.
- `operating-model.html` — new **Executive** view (posture sentence, critical
  systems reachable, trend vs target, what the next fixes buy, deadlines,
  exposure by service, decisions needed); analyst view shows the action plan,
  route likelihoods and bands; autonomy view shows both axes, gates and
  demotion. All data generated from the reference engine.

#### Added
- `docs/PLAN.md` §0 (review table), §1.2 RACI, §1.4 build vs buy, §10
  deadlines/exceptions/closure, §13 leadership KPIs and baseline, §14.2
  platform security.
- `reference/` — dependency-free engine, synthetic estate, console data
  builder. `tests/` — 24 tests incl. negative cases, each seen to fail under a mutation of the rule it guards. `package.json`,
  `.github/workflows/check.yml`.

### Revision 1

### Added
- `docs/PLAN.md` — single consolidated design document (operating model,
  architecture, capability-state graph, reachability, Path Risk Score, autonomy
  ladder, decisions, production-ready prompt) with flow diagrams.
- `docs/BUILD_PLAN.md` — build-execution plan (milestones M0–M4, work-packages,
  acceptance/verification, safety gates) for a coding session to work through.
- `operating-model.html` — self-contained mock console: a synthetic dashboard
  (choke points, top paths, safe-to-ignore, coverage), an autonomy-tier switcher
  stating what each of L0–L3 enables and locks, and a step-through walkthrough.

### Changed
- Consolidated the five earlier design docs (`BLUEPRINT`, `PATH_RISK_SCORE`,
  `AUTONOMY_AND_ROADMAP`, `PRODUCTION_PROMPT`, `DECISIONS`) into the single
  `docs/PLAN.md`, per the author's request for one plan document. The operating
  model is now `PLAN.md` §1.

### Removed
- The five separate design docs, superseded by `docs/PLAN.md`.
