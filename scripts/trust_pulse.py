"""Agent Trust Pulse — Free ($0/mo) Historical Uptime, Schema-Drift & Safety Ledger.

Self-contained deterministic runner designed for scheduled GitHub Actions (Ubuntu)
and local execution alike. Zero hardcoded host paths, zero LLM calls, zero auth,
zero POSTs to external targets.

Vendored deterministic engines (under scripts/vendor/):
  - vendor.guard (validate_agent_card, scan_agent_card)
  - vendor.converter (parse_spec, analyze_openapi_spec)

Polite read-only HTTP GET checks (timeout=15s, explicit User-Agent, 2 MB cap)
against targets listed in benchmark/sources.json, updating:
  - benchmark/data.json
  - benchmark/pulse_summary.json
  - benchmark/changes.json
  - benchmark/history/<id>.json (rolling last 360 entries = 90 days @ 4x/day)
  - benchmark/report.md
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
DEFAULT_BENCHMARK_DIR = REPO_ROOT / "benchmark"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from vendor.converter import analyze_openapi_spec, parse_spec  # noqa: E402
from vendor.guard import scan_agent_card, validate_agent_card  # noqa: E402

USER_AGENT = (
    "bladesofhammer-trust-pulse/1.0 "
    "(read-only deterministic audit; +https://bladesofhammer-cell.github.io/benchmark/)"
)
HTTP_TIMEOUT_S = 15
MAX_RESPONSE_BYTES = 2_000_000  # 2 MB cap matching converter.py MAX_SPEC_CHARS
MAX_HISTORY_ENTRIES = 360  # 90 days @ 4x/day (every 6h)
MAX_CHANGE_EVENTS = 500
CADENCE = "every_6h"
SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")

METHODOLOGY = (
    "Deterministic, zero-LLM, read-only HTTP GET audit (15s timeout, no auth, no paid boosts). "
    "A2A Agent Cards are validated via a2a-card-guard (validate_agent_card: schema score 0-100) "
    "and security-scanned (scan_agent_card: trust score 0-100 checking invisible Unicode, bidi "
    "overrides, homoglyphs, unsafe URLs, and prompt injection). OpenAPI/Swagger specs are analyzed "
    "via openapi-to-mcp-converter (analyze_openapi_spec: MCP readiness score 0-100, operation count, "
    "full vs compact estimated tokens). Overall grade averages available measured component scores: "
    "40% card + 40% trust + 20% MCP when both exist; 50% card + 50% trust for card-only agents; "
    "100% MCP for OpenAPI-only specs (A>=90, B>=80, C>=65, D<65, N/A if unreachable/unparseable). "
    "Historical uptime (HTTP 2xx/3xx), p50/p95 latency, canonical SHA-256 schema drift, and change "
    "events are recorded on a rolling 90-day ledger (360 checks @ every 6h). "
    "First-party endpoints are explicitly tagged first_party=true."
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _http_get(url: str, timeout: int = HTTP_TIMEOUT_S) -> dict[str, Any]:
    """Perform a single polite, read-only HTTP GET request (2 MB cap)."""
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/yaml, text/yaml, text/plain;q=0.8, */*;q=0.5",
        },
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            elapsed_ms = int(round((time.perf_counter() - started) * 1000))
            truncated = len(raw) > MAX_RESPONSE_BYTES
            if truncated:
                raw = raw[:MAX_RESPONSE_BYTES]
            text = raw.decode("utf-8", errors="replace")
            return {
                "ok": True,
                "status": int(resp.status),
                "latency_ms": elapsed_ms,
                "content_type": str(resp.headers.get("Content-Type") or ""),
                "body": text,
                "truncated": truncated,
                "final_url": str(resp.geturl() or url),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        return {
            "ok": False,
            "status": int(exc.code),
            "latency_ms": elapsed_ms,
            "content_type": str(exc.headers.get("Content-Type") or "") if exc.headers else "",
            "body": "",
            "truncated": False,
            "final_url": url,
            "error": f"HTTP {exc.code} {exc.reason}",
        }
    except Exception as exc:
        elapsed_ms = int(round((time.perf_counter() - started) * 1000))
        return {
            "ok": False,
            "status": None,
            "latency_ms": elapsed_ms,
            "content_type": "",
            "body": "",
            "truncated": False,
            "final_url": url,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _is_https_url(url: Optional[str]) -> bool:
    if not url:
        return False
    return urlparse(url.strip()).scheme.lower() == "https"


def _is_http_up(http_status: Any) -> bool:
    return isinstance(http_status, int) and not isinstance(http_status, bool) and 200 <= http_status < 400


def _compute_grade(
    card_score: Optional[int],
    trust_score: Optional[int],
    mcp_score: Optional[int],
) -> tuple[str, Optional[float]]:
    if card_score is not None and trust_score is not None and mcp_score is not None:
        composite = round(0.4 * card_score + 0.4 * trust_score + 0.2 * mcp_score, 1)
    elif card_score is not None and trust_score is not None:
        composite = round(0.5 * card_score + 0.5 * trust_score, 1)
    elif mcp_score is not None:
        composite = round(float(mcp_score), 1)
    else:
        return "N/A", None

    if composite >= 90:
        return "A", composite
    if composite >= 80:
        return "B", composite
    if composite >= 65:
        return "C", composite
    return "D", composite


def _canonical_sha256(parts: dict[str, Any]) -> Optional[str]:
    """Compute a deterministic SHA-256 hex digest over canonicalized JSON artifacts."""
    if not parts:
        return None
    canonical = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _percentile(values: list[int], pct: float) -> Optional[int]:
    """Nearest-rank percentile over measured integer latencies."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return int(ordered[rank])


def _load_json_list(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _write_compact_history(path: Path, entries: list[dict[str, Any]]) -> None:
    """Write history as compact JSON array (one entry per line for minimal git diffs)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not entries:
        path.write_text("[]\n", encoding="utf-8")
        return
    lines = [json.dumps(entry, separators=(",", ":"), ensure_ascii=False) for entry in entries]
    path.write_text("[\n" + ",\n".join(lines) + "\n]\n", encoding="utf-8")


def _detect_changes(
    ts: str,
    target_id: str,
    name: str,
    prev: Optional[dict[str, Any]],
    curr: dict[str, Any],
) -> tuple[bool, list[dict[str, Any]]]:
    """Compare current measured entry against the previous history entry."""
    if prev is None:
        return False, []

    events: list[dict[str, Any]] = []
    drift_detected = False

    prev_sha = prev.get("sha256")
    curr_sha = curr.get("sha256")
    if prev_sha and curr_sha and prev_sha != curr_sha:
        drift_detected = True
        events.append({
            "ts": ts,
            "id": target_id,
            "name": name,
            "type": "schema_drift",
            "summary": f"Schema SHA-256 changed ({str(prev_sha)[:12]} -> {str(curr_sha)[:12]}).",
            "old": {"sha256": prev_sha, "tokens": prev.get("tokens")},
            "new": {"sha256": curr_sha, "tokens": curr.get("tokens")},
        })

    prev_http = prev.get("http")
    curr_http = curr.get("http")
    if prev_http != curr_http:
        was_up = _is_http_up(prev_http)
        is_up = _is_http_up(curr_http)
        if was_up != is_up:
            label = "Recovered" if is_up else "Down"
            summary = f"{label}: HTTP {prev_http} -> {curr_http}."
        else:
            summary = f"HTTP status changed ({prev_http} -> {curr_http})."
        events.append({
            "ts": ts,
            "id": target_id,
            "name": name,
            "type": "status_change",
            "summary": summary,
            "old": {"http": prev_http},
            "new": {"http": curr_http},
        })

    score_changes: list[str] = []
    old_scores: dict[str, Any] = {}
    new_scores: dict[str, Any] = {}
    for field, label in (
        ("card_score", "card_score"),
        ("trust_score", "trust_score"),
        ("grade", "grade"),
    ):
        old_val = prev.get(field)
        new_val = curr.get(field)
        if old_val != new_val:
            score_changes.append(f"{label} {old_val} -> {new_val}")
            old_scores[field] = old_val
            new_scores[field] = new_val
    if score_changes:
        events.append({
            "ts": ts,
            "id": target_id,
            "name": name,
            "type": "score_change",
            "summary": "Score/grade changed: " + ", ".join(score_changes) + ".",
            "old": old_scores,
            "new": new_scores,
        })

    return drift_detected, events


def evaluate_target(target: dict[str, Any], timeout: int = HTTP_TIMEOUT_S) -> dict[str, Any]:
    """Audit a single target from sources.json without fabricating missing data."""
    target_id = str(target["id"])
    if not SAFE_ID_RE.match(target_id):
        raise ValueError(f"Unsafe target id '{target_id}'. Only [a-zA-Z0-9._-] allowed.")

    name = str(target["name"])
    category = str(target.get("category") or "api-spec")
    first_party = bool(target.get("first_party", False))
    homepage_url = str(target.get("homepage_url") or "")
    card_url: Optional[str] = target.get("card_url") or None
    openapi_url: Optional[str] = target.get("openapi_url") or None
    target_note = str(target.get("notes") or "").strip()

    notes_parts: list[str] = []
    if target_note:
        notes_parts.append(target_note)

    http_status: Optional[int] = None
    latency_ms: Optional[int] = None
    checked_urls = [u for u in (card_url, openapi_url, homepage_url) if u]
    uses_https = all(_is_https_url(u) for u in checked_urls) if checked_urls else False

    card_version = "none" if card_url is None else "error"
    card_valid: Optional[bool] = None
    card_score: Optional[int] = None
    trust_score: Optional[int] = None
    risk_level = "n/a"
    finding_count: Optional[int] = None

    mcp_ops_count: Optional[int] = None
    mcp_tokens_full: Optional[int] = None
    mcp_tokens_compact: Optional[int] = None
    token_savings_pct: Optional[float] = None
    mcp_score: Optional[int] = None

    canonical_artifacts: dict[str, Any] = {}

    # 1. Fetch & audit A2A Agent Card (if configured)
    card_ok = False
    if card_url:
        resp = _http_get(card_url, timeout=timeout)
        http_status = resp["status"]
        latency_ms = resp["latency_ms"]
        if resp["ok"]:
            if resp["truncated"]:
                card_version = "error"
                notes_parts.append("Agent Card exceeded 2MB safety cap.")
            else:
                try:
                    parsed_card = json.loads(resp["body"])
                    if not isinstance(parsed_card, dict):
                        raise ValueError("JSON root is not an object.")
                    val = validate_agent_card(parsed_card, version="auto")
                    scan = scan_agent_card(parsed_card)
                    detected = str(val.get("detected_version") or "unknown")
                    card_version = detected if detected in {"1.0", "0.3", "dual"} else "error"
                    card_valid = bool(val.get("valid"))
                    card_score = int(val.get("score", 0))
                    trust_score = int(scan.get("trust_score", 0))
                    risk_level = str(scan.get("risk_level") or "n/a")
                    finding_count = int(scan.get("stats", {}).get("finding_count", 0))
                    canonical_artifacts["card"] = parsed_card
                    card_ok = True
                    err_cnt = int(val.get("stats", {}).get("error_count", 0))
                    warn_cnt = int(val.get("stats", {}).get("warning_count", 0))
                    notes_parts.append(
                        f"Card {card_version}: {err_cnt} schema err, {warn_cnt} warn, {finding_count} security finding(s)."
                    )
                except Exception as exc:
                    card_version = "error"
                    notes_parts.append(f"Card parse/validation error: {exc}")
        else:
            if resp["status"] == 404:
                card_version = "none"
                notes_parts.append("Agent Card endpoint returned 404 (no_card).")
            else:
                card_version = "error"
                notes_parts.append(f"Agent Card fetch failed: {resp['error']}.")

    # 2. Fetch & audit OpenAPI/Swagger spec (if configured)
    spec_ok = False
    if openapi_url:
        resp = _http_get(openapi_url, timeout=timeout)
        if http_status is None:
            http_status = resp["status"]
        if latency_ms is None:
            latency_ms = resp["latency_ms"]
        elif resp["ok"] and not card_ok:
            http_status = resp["status"]
            latency_ms = resp["latency_ms"]

        if resp["ok"]:
            if resp["truncated"]:
                notes_parts.append("OpenAPI spec exceeded 2MB safety cap; skipped full MCP conversion.")
            else:
                lower_url = openapi_url.lower()
                fmt = "yaml" if lower_url.endswith((".yaml", ".yml")) else "auto"
                try:
                    parsed_spec = parse_spec(resp["body"], fmt=fmt)
                    analysis = analyze_openapi_spec(parsed_spec)
                    mcp_ops_count = int(analysis.get("operation_count", 0))
                    mcp_tokens_full = int(analysis.get("estimated_tokens_full", 0))
                    mcp_tokens_compact = int(analysis.get("estimated_tokens_compact", 0))
                    token_savings_pct = float(analysis.get("potential_token_savings_pct", 0.0))
                    mcp_score = int(analysis.get("mcp_validation_score", 0))
                    canonical_artifacts["openapi"] = parsed_spec
                    spec_ok = True
                    notes_parts.append(
                        f"OpenAPI {analysis.get('spec_version')}: {mcp_ops_count} ops, "
                        f"MCP score {mcp_score}/100, {token_savings_pct}% compact savings."
                    )
                except Exception as exc:
                    notes_parts.append(f"OpenAPI analysis failed: {exc}")
        else:
            notes_parts.append(f"OpenAPI fetch failed: {resp['error']}.")

    if card_ok or spec_ok:
        status = "ok"
    elif http_status == 404 and card_url and not openapi_url:
        status = "no_card"
    elif http_status is not None and 200 <= http_status < 300:
        status = "error"
    else:
        status = "unreachable"

    overall_grade, _composite = _compute_grade(card_score, trust_score, mcp_score)
    if not card_url and spec_ok:
        notes_parts.append("OpenAPI-only target (no A2A Agent Card configured).")

    return {
        "id": target_id,
        "name": name,
        "category": category,
        "first_party": first_party,
        "homepage_url": homepage_url,
        "card_url": card_url,
        "openapi_url": openapi_url,
        "status": status,
        "http_status": http_status,
        "latency_ms": latency_ms,
        "https": uses_https,
        "card_version": card_version,
        "card_valid": card_valid,
        "card_score": card_score,
        "trust_score": trust_score,
        "risk_level": risk_level,
        "finding_count": finding_count,
        "mcp_ops_count": mcp_ops_count,
        "mcp_tokens_full": mcp_tokens_full,
        "mcp_tokens_compact": mcp_tokens_compact,
        "token_savings_pct": token_savings_pct,
        "overall_grade": overall_grade,
        "notes": " ".join(notes_parts),
        "schema_sha256": _canonical_sha256(canonical_artifacts),
    }


def build_summary(
    results: list[dict[str, Any]],
    pulse_summary: dict[str, Any],
) -> dict[str, Any]:
    reachable = sum(
        1 for r in results if isinstance(r.get("http_status"), int) and 200 <= r["http_status"] < 300
    )
    card_scores = [r["card_score"] for r in results if isinstance(r.get("card_score"), (int, float))]
    trust_scores = [r["trust_score"] for r in results if isinstance(r.get("trust_score"), (int, float))]
    a2a_v1_count = sum(1 for r in results if r.get("card_version") in {"1.0", "dual"})
    a2a_v03_count = sum(1 for r in results if r.get("card_version") == "0.3")

    return {
        "total_targets": len(results),
        "reachable": reachable,
        "avg_card_score": round(sum(card_scores) / len(card_scores), 1) if card_scores else 0,
        "avg_trust_score": round(sum(trust_scores) / len(trust_scores), 1) if trust_scores else 0,
        "a2a_v1_count": a2a_v1_count,
        "a2a_v03_count": a2a_v03_count,
        "total_checks_recorded": pulse_summary["total_checks_recorded"],
        "avg_uptime_pct": pulse_summary["avg_uptime_pct"],
        "drift_events_total": pulse_summary["drift_events_total"],
        "cadence": CADENCE,
    }


def render_markdown_report(payload: dict[str, Any], pulse_summary: dict[str, Any]) -> str:
    s = payload["summary"]
    lines: list[str] = [
        "# Agent Trust Pulse — A2A & MCP Safety, Uptime & Schema-Drift Ledger",
        "",
        f"- **Generated:** `{payload['generated_at']}`",
        f"- **Cadence:** `{pulse_summary['cadence']}` (rolling 90-day ledger, max {MAX_HISTORY_ENTRIES} checks/target)",
        f"- **Targets Audited:** {s['total_targets']} ({s['reachable']} reachable with HTTP 2xx)",
        f"- **Total Checks Recorded:** {pulse_summary['total_checks_recorded']}",
        f"- **Avg Historical Uptime:** {pulse_summary['avg_uptime_pct']}%",
        f"- **Schema Drift Events Recorded:** {pulse_summary['drift_events_total']} (`{pulse_summary['change_events_total']}` total change events)",
        f"- **Avg A2A Card Score:** {s['avg_card_score']} / 100",
        f"- **Avg A2A Trust Score:** {s['avg_trust_score']} / 100",
        f"- **A2A v1.0 / Dual Cards:** {s['a2a_v1_count']} | **Legacy v0.3-only Cards:** {s['a2a_v03_count']}",
        "",
        "## Machine-Readable Endpoints",
        "",
        "- [`./data.json`](./data.json) — latest full benchmark snapshot with pulse rollups",
        "- [`./pulse_summary.json`](./pulse_summary.json) — overall ledger KPIs and per-target rollups",
        "- [`./changes.json`](./changes.json) — detected schema-drift, status, and score change events",
        "- `./history/<id>.json` — rolling 360-check compact history per target",
        "",
        "## Methodology",
        "",
        payload["methodology"],
        "",
        "> **Disclosure:** First-party tools built by `bladesofhammer-cell` are explicitly marked "
        "`1st-party` in the table and `\"first_party\": true` in `data.json`. No paid boosts, "
        "manual score overrides, or LLM judges are used.",
        "",
        "## Live Benchmark & Pulse Results",
        "",
        "| Target | Party | HTTP | Uptime | Checks | p50 / p95 ms | A2A Ver | Card | Trust | MCP Ops | Full -> Compact Tok | Savings | Drift | Grade |",
        "| --- | --- | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |",
    ]

    def _fmt(val: Any, suffix: str = "") -> str:
        return "—" if val is None else f"{val}{suffix}"

    for r in payload["results"]:
        party = "1st-party" if r["first_party"] else "3rd-party"
        target_cell = f"[{r['name']}]({r['homepage_url']})" if r.get("homepage_url") else r["name"]
        tok_cell = (
            f"{r['mcp_tokens_full']} -> {r['mcp_tokens_compact']}"
            if r["mcp_tokens_full"] is not None and r["mcp_tokens_compact"] is not None
            else "—"
        )
        lat_cell = (
            f"{r['p50_latency_ms']} / {r['p95_latency_ms']}"
            if r["p50_latency_ms"] is not None and r["p95_latency_ms"] is not None
            else "—"
        )
        drift_cell = "DRIFT" if r["drift_detected"] else "stable"
        lines.append(
            f"| {target_cell} | {party} | "
            f"{_fmt(r['http_status'])} | {_fmt(r['uptime_pct'], '%')} | {r['checks_count']} | {lat_cell} | "
            f"`{r['card_version']}` | {_fmt(r['card_score'])} | {_fmt(r['trust_score'])} | "
            f"{_fmt(r['mcp_ops_count'])} | {tok_cell} | "
            f"{_fmt(r['token_savings_pct'], '%')} | `{drift_cell}` | **{r['overall_grade']}** |"
        )

    lines.extend(["", "## Notes & Diagnostics", ""])
    for r in payload["results"]:
        party_tag = " *(first-party)*" if r["first_party"] else ""
        sha_short = r["schema_sha256"][:12] if r.get("schema_sha256") else "none"
        lines.append(f"- **{r['name']}**{party_tag} (`sha256:{sha_short}`): {r['notes']}")
    lines.append("")
    return "\n".join(lines)


def run_trust_pulse(benchmark_dir: Path, timeout: int = HTTP_TIMEOUT_S) -> dict[str, Any]:
    sources_path = benchmark_dir / "sources.json"
    out_data_path = benchmark_dir / "data.json"
    out_summary_path = benchmark_dir / "pulse_summary.json"
    out_changes_path = benchmark_dir / "changes.json"
    out_report_path = benchmark_dir / "report.md"
    history_dir = benchmark_dir / "history"
    history_dir.mkdir(parents=True, exist_ok=True)

    sources_raw = json.loads(sources_path.read_text(encoding="utf-8"))
    targets = sources_raw.get("targets") if isinstance(sources_raw, dict) else sources_raw
    if not isinstance(targets, list):
        raise ValueError("sources.json must be a JSON array or an object with a 'targets' array.")

    generated_at = _utc_now_iso()
    existing_changes = _load_json_list(out_changes_path)
    new_events: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    pulse_targets: dict[str, dict[str, Any]] = {}

    # Track last_change_at from prior recorded events (newest first or arbitrary order)
    last_change_by_id: dict[str, str] = {}
    for ev in existing_changes:
        eid = ev.get("id")
        ets = ev.get("ts")
        if isinstance(eid, str) and isinstance(ets, str):
            if eid not in last_change_by_id or ets > last_change_by_id[eid]:
                last_change_by_id[eid] = ets

    for idx, target in enumerate(targets):
        tid = str(target.get("id", f"target-{idx}"))
        print(f"[{idx + 1}/{len(targets)}] Checking {tid} ...", flush=True)
        res = evaluate_target(target, timeout=timeout)

        history_path = history_dir / f"{tid}.json"
        history = _load_json_list(history_path)
        prev_entry = history[-1] if history else None

        curr_entry: dict[str, Any] = {
            "ts": generated_at,
            "http": res["http_status"],
            "ms": res["latency_ms"],
            "card_score": res["card_score"],
            "trust_score": res["trust_score"],
            "tokens": res["mcp_tokens_compact"],
            "grade": res["overall_grade"],
            "sha256": res["schema_sha256"],
        }

        drift_detected, target_events = _detect_changes(
            ts=generated_at,
            target_id=tid,
            name=res["name"],
            prev=prev_entry,
            curr=curr_entry,
        )
        if target_events:
            new_events.extend(target_events)
            last_change_by_id[tid] = generated_at

        history.append(curr_entry)
        if len(history) > MAX_HISTORY_ENTRIES:
            history = history[-MAX_HISTORY_ENTRIES:]
        _write_compact_history(history_path, history)

        checks_count = len(history)
        up_count = sum(1 for h in history if _is_http_up(h.get("http")))
        uptime_pct = round((up_count / checks_count) * 100.0, 1) if checks_count else 0.0
        latencies = [int(h["ms"]) for h in history if isinstance(h.get("ms"), (int, float)) and not isinstance(h.get("ms"), bool)]
        p50_ms = _percentile(latencies, 50.0)
        p95_ms = _percentile(latencies, 95.0)
        last_change_at = last_change_by_id.get(tid)
        history_url = f"./history/{tid}.json"

        res.update({
            "uptime_pct": uptime_pct,
            "checks_count": checks_count,
            "p50_latency_ms": p50_ms,
            "p95_latency_ms": p95_ms,
            "drift_detected": drift_detected,
            "last_change_at": last_change_at,
            "history_url": history_url,
        })
        results.append(res)

        pulse_targets[tid] = {
            "name": res["name"],
            "first_party": res["first_party"],
            "status": res["status"],
            "http_status": res["http_status"],
            "uptime_pct": uptime_pct,
            "checks_count": checks_count,
            "p50_latency_ms": p50_ms,
            "p95_latency_ms": p95_ms,
            "schema_sha256": res["schema_sha256"],
            "drift_detected": drift_detected,
            "last_change_at": last_change_at,
            "overall_grade": res["overall_grade"],
            "card_score": res["card_score"],
            "trust_score": res["trust_score"],
            "history_url": history_url,
        }

        print(
            f"    -> status={res['status']} http={res['http_status']} ms={res['latency_ms']} "
            f"uptime={uptime_pct}% checks={checks_count} drift={drift_detected} grade={res['overall_grade']}",
            flush=True,
        )

    # Newest events first, capped at MAX_CHANGE_EVENTS
    all_changes = (list(reversed(new_events)) + existing_changes)[:MAX_CHANGE_EVENTS]
    total_checks_recorded = sum(t["checks_count"] for t in pulse_targets.values())
    avg_uptime_pct = (
        round(sum(t["uptime_pct"] for t in pulse_targets.values()) / len(pulse_targets), 1)
        if pulse_targets
        else 0.0
    )
    drift_events_total = sum(1 for ev in all_changes if ev.get("type") == "schema_drift")

    pulse_summary: dict[str, Any] = {
        "generated_at": generated_at,
        "total_targets": len(results),
        "total_checks_recorded": total_checks_recorded,
        "avg_uptime_pct": avg_uptime_pct,
        "drift_events_total": drift_events_total,
        "change_events_total": len(all_changes),
        "cadence": CADENCE,
        "history_retention_days": 90,
        "max_history_entries": MAX_HISTORY_ENTRIES,
        "targets": pulse_targets,
    }

    data_payload: dict[str, Any] = {
        "generated_at": generated_at,
        "methodology": METHODOLOGY,
        "summary": build_summary(results, pulse_summary),
        "results": results,
    }

    out_data_path.write_text(json.dumps(data_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_summary_path.write_text(json.dumps(pulse_summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_changes_path.write_text(json.dumps(all_changes, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out_report_path.write_text(render_markdown_report(data_payload, pulse_summary), encoding="utf-8")

    return data_payload


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run Agent Trust Pulse deterministic ledger check.")
    parser.add_argument("--benchmark-dir", type=Path, default=DEFAULT_BENCHMARK_DIR)
    parser.add_argument("--timeout", type=int, default=HTTP_TIMEOUT_S)
    args = parser.parse_args(argv)

    run_trust_pulse(benchmark_dir=args.benchmark_dir, timeout=args.timeout)
    print(f"Updated Trust Pulse ledger in {args.benchmark_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
