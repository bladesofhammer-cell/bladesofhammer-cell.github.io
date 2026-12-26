# Independent A2A & MCP Safety/Quality Benchmark

- **Generated:** `2026-12-26T12:37:40Z`
- **Targets Audited:** 14 (13 reachable with HTTP 2xx)
- **Avg A2A Card Score:** 96.2 / 100
- **Avg A2A Trust Score:** 100.0 / 100
- **A2A v1.0 / Dual Cards:** 2 | **Legacy v0.3-only Cards:** 2

## Methodology

Deterministic, zero-LLM, read-only HTTP GET audit (15s timeout, no auth, no paid boosts). A2A Agent Cards are validated via a2a-card-guard (validate_agent_card: schema score 0-100) and security-scanned (scan_agent_card: trust score 0-100 checking invisible Unicode, bidi overrides, homoglyphs, unsafe URLs, and prompt injection). OpenAPI/Swagger specs are analyzed via openapi-to-mcp-converter (analyze_openapi_spec: MCP readiness score 0-100, operation count, full vs compact estimated tokens). Overall grade averages available measured component scores: 40% card + 40% trust + 20% MCP when both exist; 50% card + 50% trust for card-only agents; 100% MCP for OpenAPI-only specs (A>=90, B>=80, C>=65, D<65, N/A if unreachable/unparseable). First-party endpoints are explicitly tagged first_party=true.

> **Disclosure:** First-party tools built by `bladesofhammer-cell` are explicitly marked `1st-party` in the table and `"first_party": true` in `data.json`. No paid boosts, manual score overrides, or LLM judges are used.

## Live Benchmark Results

| Target | Party | Category | HTTP | Latency | A2A Ver | Card | Trust | Risk | MCP Ops | Full -> Compact Tok | Savings | Grade |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | :---: |
| [SEC EDGAR XBRL Normalizer](https://bladesofhammer-cell.github.io/#sec-edgar-xbrl-normalizer) | 1st-party | `finance` | 200 | 316 ms | `0.3` | 90 | 100 | `low` | 9 | 1093 -> 594 | 45.7% | **A** |
| [EDI Match Gate](https://bladesofhammer-cell.github.io/#edi-match-gate) | 1st-party | `logistics` | 200 | 282 ms | `1.0` | 100 | 100 | `low` | 12 | 1245 -> 811 | 34.9% | **A** |
| [A2A Card Guard](https://bladesofhammer-cell.github.io/#a2a-card-guard) | 1st-party | `security` | 200 | 293 ms | `1.0` | 100 | 100 | `low` | 12 | 1189 -> 716 | 39.8% | **A** |
| [OpenAPI to MCP Converter](https://bladesofhammer-cell.github.io/#openapi-to-mcp-converter) | 1st-party | `developer-tools` | 200 | 296 ms | `0.3` | 95 | 100 | `low` | 9 | 1048 -> 750 | 28.4% | **A** |
| [Swagger Petstore (OpenAPI 3.0)](https://petstore3.swagger.io/) | 3rd-party | `api-spec` | 200 | 459 ms | `none` | — | — | `n/a` | 19 | 2784 -> 1540 | 44.7% | **A** |
| [Swagger Petstore (Swagger 2.0)](https://petstore.swagger.io/) | 3rd-party | `api-spec` | 200 | 436 ms | `none` | — | — | `n/a` | 20 | 2679 -> 1589 | 40.7% | **A** |
| [Frankfurter FX API](https://frankfurter.dev/) | 3rd-party | `finance` | 200 | 190 ms | `none` | — | — | `n/a` | 5 | 1290 -> 926 | 28.2% | **A** |
| [US National Weather Service API](https://www.weather.gov/documentation/services-web-api) | 3rd-party | `api-spec` | 200 | 511 ms | `none` | — | — | `n/a` | 71 | 19320 -> 13753 | 28.8% | **C** |
| [Wikipedia REST API v1](https://en.wikipedia.org/api/rest_v1/) | 3rd-party | `api-spec` | 200 | 628 ms | `none` | — | — | `n/a` | 49 | 11648 -> 5581 | 52.1% | **A** |
| [Crossref REST API](https://api.crossref.org/) | 3rd-party | `api-spec` | 200 | 509 ms | `none` | — | — | `n/a` | 18 | 5777 -> 3916 | 32.2% | **A** |
| [httpbin API](https://httpbin.org/) | 3rd-party | `developer-tools` | 200 | 396 ms | `none` | — | — | `n/a` | 73 | 6428 -> 3890 | 39.5% | **A** |
| [PokéAPI (OpenAPI 3.1 YAML)](https://pokeapi.co/) | 3rd-party | `api-spec` | 200 | 332 ms | `none` | — | — | `n/a` | 102 | 16628 -> 8211 | 50.6% | **A** |
| [xkcd JSON API (APIs.guru YAML)](https://xkcd.com/json.html) | 3rd-party | `api-spec` | 200 | 160 ms | `none` | — | — | `n/a` | 2 | 127 -> 79 | 37.8% | **A** |
| [A2A Protocol Official Site](https://a2a-protocol.org/) | 3rd-party | `a2a-agent` | 404 | 154 ms | `none` | — | — | `n/a` | — | — | — | **N/A** |

## Notes & Diagnostics

- **SEC EDGAR XBRL Normalizer** *(first-party)*: First-party deterministic US-GAAP XBRL normalizer (v0.3 agent.json). Card 0.3: 0 schema err, 2 warn, 0 security finding(s). OpenAPI 3.1.0: 9 ops, MCP score 100/100, 45.7% compact savings.
- **EDI Match Gate** *(first-party)*: First-party ANSI X12 3-way match & freight audit engine (v1.0 agent-card.json). Card 1.0: 0 schema err, 0 warn, 0 security finding(s). OpenAPI 3.1.0: 12 ops, MCP score 100/100, 34.9% compact savings.
- **A2A Card Guard** *(first-party)*: First-party A2A Agent Card validator & poisoning scanner (v1.0 agent-card.json). Card 1.0: 0 schema err, 0 warn, 0 security finding(s). OpenAPI 3.1.0: 12 ops, MCP score 100/100, 39.8% compact savings.
- **OpenAPI to MCP Converter** *(first-party)*: First-party OpenAPI/Swagger to MCP schema converter (v0.3 agent.json). Card 0.3: 0 schema err, 1 warn, 0 security finding(s). OpenAPI 3.1.0: 9 ops, MCP score 100/100, 28.4% compact savings.
- **Swagger Petstore (OpenAPI 3.0)**: Canonical public OpenAPI 3.0 reference specification. OpenAPI 3.0.4: 19 ops, MCP score 100/100, 44.7% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Swagger Petstore (Swagger 2.0)**: Legacy Swagger 2.0 reference spec tested for backward-compatible MCP conversion. OpenAPI swagger-2.0: 20 ops, MCP score 100/100, 40.7% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Frankfurter FX API**: Public central-bank foreign exchange rate API (OpenAPI 3.1). OpenAPI 3.1.2: 5 ops, MCP score 100/100, 28.2% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **US National Weather Service API**: Large real-world US government OpenAPI 3.1 specification (weather.gov). OpenAPI 3.1.2: 71 ops, MCP score 70/100, 28.8% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Wikipedia REST API v1**: High-traffic public OpenAPI 3.0 specification served by Wikimedia. OpenAPI 3.0.1: 49 ops, MCP score 95/100, 52.1% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **Crossref REST API**: Public scholarly DOI/metadata API (Swagger 2.0 JSON). OpenAPI swagger-2.0: 18 ops, MCP score 100/100, 32.2% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **httpbin API**: Classic HTTP request/response testing API (Swagger 2.0 JSON). OpenAPI swagger-2.0: 73 ops, MCP score 100/100, 39.5% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **PokéAPI (OpenAPI 3.1 YAML)**: Large real-world OpenAPI 3.1 YAML specification (tests token-budget bloat). OpenAPI 3.1.0: 102 ops, MCP score 95/100, 50.6% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **xkcd JSON API (APIs.guru YAML)**: Minimal OpenAPI 3.0 YAML specification from APIs.guru directory. OpenAPI 3.0.0: 2 ops, MCP score 100/100, 37.8% compact savings. OpenAPI-only target (no A2A Agent Card configured).
- **A2A Protocol Official Site**: Well-known A2A v1.0 discovery path probe on the official protocol domain. Agent Card endpoint returned 404 (no_card).
