# Agent Trust Pulse — A2A & MCP Safety, Uptime & Schema-Drift Ledger

- **Generated:** `2026-12-26T14:00:54Z`
- **Cadence:** `every_6h` (rolling 90-day ledger, max 360 checks/target)
- **Targets Audited:** 14 (13 reachable with HTTP 2xx)
- **Total Checks Recorded:** 14
- **Avg Historical Uptime:** 92.9%
- **Schema Drift Events Recorded:** 0 (`0` total change events)
- **Avg A2A Card Score:** 96.2 / 100
- **Avg A2A Trust Score:** 100.0 / 100
- **A2A v1.0 / Dual Cards:** 2 | **Legacy v0.3-only Cards:** 2

## Machine-Readable Endpoints

- [`./data.json`](./data.json) — latest full benchmark snapshot with pulse rollups
- [`./pulse_summary.json`](./pulse_summary.json) — overall ledger KPIs and per-target rollups
- [`./changes.json`](./changes.json) — detected schema-drift, status, and score change events
- `./history/<id>.json` — rolling 360-check compact history per target

## Methodology

Deterministic, zero-LLM, read-only HTTP GET audit (15s timeout, no auth, no paid boosts). A2A Agent Cards are validated via a2a-card-guard (validate_agent_card: schema score 0-100) and security-scanned (scan_agent_card: trust score 0-100 checking invisible Unicode, bidi overrides, homoglyphs, unsafe URLs, and prompt injection). OpenAPI/Swagger specs are analyzed via openapi-to-mcp-converter (analyze_openapi_spec: MCP readiness score 0-100, operation count, full vs compact estimated tokens). Overall grade averages available measured component scores: 40% card + 40% trust + 20% MCP when both exist; 50% card + 50% trust for card-only agents; 100% MCP for OpenAPI-only specs (A>=90, B>=80, C>=65, D<65, N/A if unreachable/unparseable). Historical uptime (HTTP 2xx/3xx), p50/p95 latency, canonical SHA-256 schema drift, and change events are recorded on a rolling 90-day ledger (360 checks @ every 6h). First-party endpoints are explicitly tagged first_party=true.

> **Disclosure:** First-party tools built by `bladesofhammer-cell` are explicitly marked `1st-party` in the table and `"first_party": true` in `data.json`. No paid boosts, manual score overrides, or LLM judges are used.

## Live Benchmark & Pulse Results

| Target | Party | HTTP | Uptime | Checks | p50 / p95 ms | A2A Ver | Card | Trust | MCP Ops | Full -> Compact Tok | Savings | Drift | Grade |
| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| [SEC EDGAR XBRL Normalizer](https://bladesofhammer-cell.github.io/#sec-edgar-xbrl-normalizer) | 1st-party | 200 | 100.0% | 1 | 324 / 324 | `0.3` | 90 | 100 | 9 | 1093 -> 594 | 45.7% | `stable` | **A** |
| [EDI Match Gate](https://bladesofhammer-cell.github.io/#edi-match-gate) | 1st-party | 200 | 100.0% | 1 | 289 / 289 | `1.0` | 100 | 100 | 12 | 1245 -> 811 | 34.9% | `stable` | **A** |
| [A2A Card Guard](https://bladesofhammer-cell.github.io/#a2a-card-guard) | 1st-party | 200 | 100.0% | 1 | 382 / 382 | `1.0` | 100 | 100 | 12 | 1189 -> 716 | 39.8% | `stable` | **A** |
| [OpenAPI to MCP Converter](https://bladesofhammer-cell.github.io/#openapi-to-mcp-converter) | 1st-party | 200 | 100.0% | 1 | 366 / 366 | `0.3` | 95 | 100 | 9 | 1048 -> 750 | 28.4% | `stable` | **A** |
| [Swagger Petstore (OpenAPI 3.0)](https://petstore3.swagger.io/) | 3rd-party | 200 | 100.0% | 1 | 360 / 360 | `none` | — | — | 19 | 2784 -> 1540 | 44.7% | `stable` | **A** |
| [Swagger Petstore (Swagger 2.0)](https://petstore.swagger.io/) | 3rd-party | 200 | 100.0% | 1 | 289 / 289 | `none` | — | — | 20 | 2679 -> 1589 | 40.7% | `stable` | **A** |
| [Frankfurter FX API](https://frankfurter.dev/) | 3rd-party | 200 | 100.0% | 1 | 171 / 171 | `none` | — | — | 5 | 1290 -> 926 | 28.2% | `stable` | **A** |
| [US National Weather Service API](https://www.weather.gov/documentation/services-web-api) | 3rd-party | 200 | 100.0% | 1 | 389 / 389 | `none` | — | — | 71 | 19320 -> 13753 | 28.8% | `stable` | **C** |
| [Wikipedia REST API v1](https://en.wikipedia.org/api/rest_v1/) | 3rd-party | 200 | 100.0% | 1 | 587 / 587 | `none` | — | — | 49 | 11648 -> 5581 | 52.1% | `stable` | **A** |
| [Crossref REST API](https://api.crossref.org/) | 3rd-party | 200 | 100.0% | 1 | 647 / 647 | `none` | — | — | 18 | 5777 -> 3916 | 32.2% | `stable` | **A** |
| [httpbin API](https://httpbin.org/) | 3rd-party | 200 | 100.0% | 1 | 566 / 566 | `none` | — | — | 73 | 6428 -> 3890 | 39.5% | `stable` | **A** |
| [PokéAPI (OpenAPI 3.1 YAML)](https://pokeapi.co/) | 3rd-party | 200 | 100.0% | 1 | 622 / 622 | `none` | — | — | 102 | 16628 -> 8211 | 50.6% | `stable` | **A** |
| [xkcd JSON API (APIs.guru YAML)](https://xkcd.com/json.html) | 3rd-party | 200 | 100.0% | 1 | 248 / 248 | `none` | — | — | 2 | 127 -> 79 | 37.8% | `stable` | **A** |
| [A2A Protocol Official Site](https://a2a-protocol.org/) | 3rd-party | 404 | 0.0% | 1 | 152 / 152 | `none` | — | — | — | — | — | `stable` | **N/A** |

## Notes & Diagnostics

- **SEC EDGAR XBRL Normalizer** *(first-party)* (`sha256:5d1b641591c6`): First-party deterministic US-GAAP XBRL normalizer (v0.3 agent.json). Card 0.3: 0 schema err, 2 warn, 0 security finding(s). OpenAPI 3.1.0: 9 ops, MCP score 100/100, 45.7% compact savings.
- **EDI Match Gate** *(first-party)* (`sha256:1dc7343175c4`): First-party ANSI X12 3-way match & freight audit engine (v1.0 agent-card.json). Card 1.0: 0 schema err, 0 warn, 0 security finding(s). OpenAPI 3.1.0: 12 ops, MCP score 100/100, 34.9% compact savings.
- **A2A Card Guard** *(first-party)* (`sha256:8ffd4c364656`): First-party A2A Agent Card validator & poisoning scanner (v1.0 agent-card.json). Card 1.0: 0 schema err, 0 warn, 0 security finding(s). OpenAPI 3.1.0: 12 ops, MCP score 100/100, 39.8% compact savings.
- **OpenAPI to MCP Converter** *(first-party)* (`sha256:f40911c73841`): First-party OpenAPI/Swagger to MCP schema converter (v0.3 agent.json). Card 0.3: 0 schema err, 1 warn, 0 security finding(s). OpenAPI 3.1.0: 9 ops, MCP score 100/100, 28.4% compact savings.
- **Swagger Petstore (OpenAPI 3.0)** (`sha256:88bf7828e085`): Canonical public OpenAPI 3.0 reference specification. OpenAPI 3.0.4: 19 ops, MCP score 100/100, 44.7% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Swagger Petstore (Swagger 2.0)** (`sha256:9da0175b5443`): Legacy Swagger 2.0 reference spec tested for backward-compatible MCP conversion. OpenAPI swagger-2.0: 20 ops, MCP score 100/100, 40.7% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Frankfurter FX API** (`sha256:a241c14243fc`): Public central-bank foreign exchange rate API (OpenAPI 3.1). OpenAPI 3.1.2: 5 ops, MCP score 100/100, 28.2% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **US National Weather Service API** (`sha256:e3a9cb3a4c8b`): Large real-world US government OpenAPI 3.1 specification (weather.gov). OpenAPI 3.1.2: 71 ops, MCP score 70/100, 28.8% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Wikipedia REST API v1** (`sha256:07e5b137feb6`): High-traffic public OpenAPI 3.0 specification served by Wikimedia. OpenAPI 3.0.1: 49 ops, MCP score 95/100, 52.1% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Crossref REST API** (`sha256:3a1e8c1e03bc`): Public scholarly DOI/metadata API (Swagger 2.0 JSON). OpenAPI swagger-2.0: 18 ops, MCP score 100/100, 32.2% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **httpbin API** (`sha256:6d58b34f9bca`): Classic HTTP request/response testing API (Swagger 2.0 JSON). OpenAPI swagger-2.0: 73 ops, MCP score 100/100, 39.5% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **PokéAPI (OpenAPI 3.1 YAML)** (`sha256:31814b6c701d`): Large real-world OpenAPI 3.1 YAML specification (tests token-budget bloat). OpenAPI 3.1.0: 102 ops, MCP score 95/100, 50.6% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **xkcd JSON API (APIs.guru YAML)** (`sha256:6921791ac102`): Minimal OpenAPI 3.0 YAML specification from APIs.guru directory. OpenAPI 3.0.0: 2 ops, MCP score 100/100, 37.8% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **A2A Protocol Official Site** (`sha256:none`): Well-known A2A v1.0 discovery path probe on the official protocol domain. Agent Card endpoint returned 404 (no_card).
