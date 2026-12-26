#!/usr/bin/env python3
"""EDGAR Snapshot & Diff Feed generator.

Pure Python stdlib pipeline that fetches real SEC EDGAR companyfacts JSON
for flagship U.S. equities, normalizes the last 5 annual 10-K fiscal periods
with full provenance, detects historical revisions/restatements and snapshot
diffs, and writes static CDN-ready JSON files under edgar/data/.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "edgar" / "data"

# SEC Fair Access requires a descriptive User-Agent with contact info.
# Note: SEC's edge WAF may return HTTP 403 for github.io / users.noreply.github.com;
# override via SEC_USER_AGENT env var (e.g. a GitHub Actions secret).
DEFAULT_USER_AGENT = "BladesofhammerResearch/1.0 (contact: research@bladesofhammer.com)"
USER_AGENT = os.environ.get("SEC_USER_AGENT", "").strip() or DEFAULT_USER_AGENT

REQUEST_DELAY_SECONDS = 0.3
REQUEST_TIMEOUT_SECONDS = 30
MAX_RETRIES = 3
DISPLAY_YEARS = 5
FETCH_YEARS = 6  # Fetch 1 extra year so YoY % is available for the oldest displayed year.
DIFF_CAP = 200
ANNUAL_FORMS = {"10-K", "10-K/A"}
MIN_ANNUAL_DAYS = 330
MAX_ANNUAL_DAYS = 390

# Verified 10-digit CIKs from https://www.sec.gov/files/company_tickers.json
TICKERS: List[Dict[str, str]] = [
    {"symbol": "AAPL", "name": "Apple Inc.", "cik": "0000320193", "tier": "free_sample"},
    {"symbol": "MSFT", "name": "Microsoft Corp.", "cik": "0000789019", "tier": "free_sample"},
    {"symbol": "NVDA", "name": "NVIDIA Corp.", "cik": "0001045810", "tier": "free_sample"},
    {"symbol": "GOOGL", "name": "Alphabet Inc.", "cik": "0001652044", "tier": "free_sample"},
    {"symbol": "AMZN", "name": "Amazon.com Inc.", "cik": "0001018724", "tier": "free_sample"},
    {"symbol": "META", "name": "Meta Platforms, Inc.", "cik": "0001326801", "tier": "preview"},
    {"symbol": "TSLA", "name": "Tesla, Inc.", "cik": "0001318605", "tier": "preview"},
    {"symbol": "BRK-B", "name": "Berkshire Hathaway Inc.", "cik": "0001067983", "tier": "preview"},
    {"symbol": "JPM", "name": "JPMorgan Chase & Co.", "cik": "0000019617", "tier": "preview"},
    {"symbol": "AVGO", "name": "Broadcom Inc.", "cik": "0001730168", "tier": "preview"},
]

# Metric extraction specs:
# (metric_name, kind ["duration"|"instant"], unit, ordered candidate us-gaap tags)
METRIC_SPECS: List[Tuple[str, str, str, List[str]]] = [
    (
        "revenue",
        "duration",
        "USD",
        [
            "RevenuesNetOfInterestExpense",
            "Revenues",
            "RevenueFromContractWithCustomerExcludingAssessedTax",
            "RevenueFromContractWithCustomerIncludingAssessedTax",
            "SalesRevenueNet",
            "TotalRevenuesAndOtherIncome",
        ],
    ),
    (
        "gross_profit",
        "duration",
        "USD",
        ["GrossProfit"],
    ),
    (
        "operating_income",
        "duration",
        "USD",
        ["OperatingIncomeLoss"],
    ),
    (
        "net_income",
        "duration",
        "USD",
        [
            "NetIncomeLoss",
            "NetIncomeLossAvailableToCommonStockholdersBasic",
            "ProfitLoss",
        ],
    ),
    (
        "diluted_eps",
        "duration",
        "USD/shares",
        ["EarningsPerShareDiluted"],
    ),
    (
        "total_assets",
        "instant",
        "USD",
        ["Assets"],
    ),
    (
        "total_liabilities",
        "instant",
        "USD",
        ["Liabilities"],
    ),
    (
        "stockholders_equity",
        "instant",
        "USD",
        [
            "StockholdersEquity",
            "StockholdersEquityIncludingPortionAttributableToNoncontrollingInterest",
        ],
    ),
    (
        "cash_and_equivalents",
        "instant",
        "USD",
        [
            "CashAndCashEquivalentsAtCarryingValue",
            "CashAndCashEquivalentsAtCarryingValueIncludingDiscontinuedOperations",
            "CashCashEquivalentsAndFederalFundsSold",
            "CashAndDueFromBanks",
            "Cash",
            "CashCashEquivalentsRestrictedCashAndRestrictedCashEquivalents",
        ],
    ),
    (
        "operating_cash_flow",
        "duration",
        "USD",
        [
            "NetCashProvidedByUsedInOperatingActivities",
            "NetCashProvidedByUsedInOperatingActivitiesContinuingOperations",
        ],
    ),
    (
        "capex",
        "duration",
        "USD",
        [
            "PaymentsToAcquirePropertyPlantAndEquipment",
            "PaymentsToAcquireProductiveAssets",
            "PaymentsForCapitalImprovements",
        ],
    ),
]

YOY_METRICS = [
    "revenue",
    "gross_profit",
    "operating_income",
    "net_income",
    "diluted_eps",
    "total_assets",
    "total_liabilities",
    "stockholders_equity",
    "cash_and_equivalents",
    "operating_cash_flow",
    "capex",
    "free_cash_flow",
]


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso_date(value: Optional[str]) -> Optional[dt.date]:
    if not value or not isinstance(value, str):
        return None
    try:
        return dt.date.fromisoformat(value[:10])
    except ValueError:
        return None


def fetch_companyfacts(cik: str) -> Dict[str, Any]:
    url = f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
    }
    last_err: Optional[Exception] = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                    raw = gzip.decompress(raw)
                return json.loads(raw.decode("utf-8"))
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_err = exc
            if isinstance(exc, urllib.error.HTTPError) and exc.code in (403, 404):
                raise
            wait = REQUEST_DELAY_SECONDS * (2 ** attempt)
            print(f"  [retry {attempt}/{MAX_RETRIES}] CIK {cik} failed ({exc}); waiting {wait:.1f}s", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError(f"Failed to fetch companyfacts for CIK {cik}: {last_err}")


def is_valid_annual_fact(fact: Dict[str, Any], kind: str) -> bool:
    form = fact.get("form")
    if form not in ANNUAL_FORMS:
        return False
    val = fact.get("val")
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return False
    end_dt = parse_iso_date(fact.get("end"))
    if end_dt is None:
        return False
    if not fact.get("filed") or not fact.get("accn"):
        return False
    if kind == "duration":
        start_dt = parse_iso_date(fact.get("start"))
        if start_dt is None:
            return False
        days = (end_dt - start_dt).days
        if not (MIN_ANNUAL_DAYS <= days <= MAX_ANNUAL_DAYS):
            return False
    else:
        # Instant balance-sheet facts must not have a start date.
        if fact.get("start"):
            return False
    return True


def extract_tag_facts(
    us_gaap: Dict[str, Any],
    tag: str,
    kind: str,
    unit: str,
) -> Dict[str, List[Dict[str, Any]]]:
    """Return {period_end: [facts sorted oldest-to-newest by filed/accn]}."""
    node = us_gaap.get(tag)
    if not isinstance(node, dict):
        return {}
    units = node.get("units")
    if not isinstance(units, dict):
        return {}
    entries = units.get(unit)
    if not isinstance(entries, list):
        return {}

    by_end: Dict[str, List[Dict[str, Any]]] = {}
    for fact in entries:
        if not isinstance(fact, dict):
            continue
        if not is_valid_annual_fact(fact, kind):
            continue
        end_str = fact["end"][:10]
        rec = {
            "val": fact["val"],
            "unit": unit,
            "end": end_str,
            "fy": int(end_str[:4]),
            "form": fact["form"],
            "filed": fact["filed"][:10],
            "accn": fact["accn"],
            "tag": tag,
        }
        # Deduplicate exact (end, accn, val) duplicates (e.g. different segment frames).
        existing = by_end.setdefault(end_str, [])
        if any(e["accn"] == rec["accn"] and e["val"] == rec["val"] for e in existing):
            continue
        existing.append(rec)

    for end_str, recs in by_end.items():
        # Prefer 10-K/A over 10-K on the same filing date, and newer filed date last.
        recs.sort(key=lambda r: (r["filed"], 1 if r["form"] == "10-K/A" else 0, r["accn"]))
        # Keep only one canonical fact per (end, accn) — the last/amended one.
        dedup_accn: Dict[str, Dict[str, Any]] = {}
        for r in recs:
            dedup_accn[r["accn"]] = r
        final = list(dedup_accn.values())
        final.sort(key=lambda r: (r["filed"], 1 if r["form"] == "10-K/A" else 0, r["accn"]))
        by_end[end_str] = final
    return by_end


def calc_pct_change(old_val: Optional[float], new_val: Optional[float]) -> Optional[float]:
    if old_val is None or new_val is None:
        return None
    if old_val == 0:
        return None
    return round(((new_val - old_val) / abs(old_val)) * 100.0, 2)


def numbers_differ(a: Any, b: Any) -> bool:
    if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return False
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    # Ignore floating point representation noise while catching real restatements.
    tol = 1e-6 if isinstance(a, float) or isinstance(b, float) else 0.0
    return abs(float(a) - float(b)) > tol


def choose_anchor_periods(
    extracted: Dict[str, Dict[str, Dict[str, Any]]],
    anchor_priority: List[str],
) -> List[str]:
    """Identify the company's canonical annual fiscal period end dates."""
    period_counts: Dict[str, int] = {}
    for metric_name in anchor_priority:
        for end_str in extracted.get(metric_name, {}):
            period_counts[end_str] = period_counts.get(end_str, 0) + 1

    if not period_counts:
        for metric_map in extracted.values():
            for end_str in metric_map:
                period_counts[end_str] = period_counts.get(end_str, 0) + 1

    # Filter to periods represented by at least 2 metrics when possible to avoid stray dates.
    strong = [p for p, c in period_counts.items() if c >= 2]
    pool = strong if len(strong) >= DISPLAY_YEARS else list(period_counts.keys())
    # Deduplicate by fiscal year (keep latest end date within the same calendar year).
    by_fy: Dict[int, str] = {}
    for end_str in sorted(pool):
        fy = int(end_str[:4])
        by_fy[fy] = end_str
    ordered = sorted(by_fy.values(), reverse=True)
    return ordered[:FETCH_YEARS]


def build_ticker_payload(
    ticker_cfg: Dict[str, str],
    companyfacts: Dict[str, Any],
    existing_payload: Optional[Dict[str, Any]],
    generated_at: str,
) -> Dict[str, Any]:
    symbol = ticker_cfg["symbol"]
    cik = ticker_cfg["cik"]
    tier = ticker_cfg["tier"]
    entity_name = companyfacts.get("entityName") or ticker_cfg["name"]
    us_gaap = (companyfacts.get("facts") or {}).get("us-gaap") or {}

    # For each metric, extract per-tag histories and choose the tag per period_end
    # favoring most recent coverage and tag priority.
    per_metric_latest: Dict[str, Dict[str, Dict[str, Any]]] = {}
    per_metric_all_histories: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

    for metric_name, kind, unit, tags in METRIC_SPECS:
        tag_histories: List[Tuple[int, str, Dict[str, List[Dict[str, Any]]]]] = []
        for idx, tag in enumerate(tags):
            hist = extract_tag_facts(us_gaap, tag, kind, unit)
            if hist:
                tag_histories.append((idx, tag, hist))

        chosen_latest: Dict[str, Dict[str, Any]] = {}
        chosen_hist: Dict[str, List[Dict[str, Any]]] = {}

        if tag_histories:
            # Rank tags for filling periods: prefer tags covering the latest period end
            # within the top group, then lower priority index.
            max_end = max(max(h.keys()) for _, _, h in tag_histories)
            max_fy = int(max_end[:4])

            def tag_rank(item: Tuple[int, str, Dict[str, List[Dict[str, Any]]]]) -> Tuple[int, int, str]:
                idx, _, h = item
                t_max_end = max(h.keys())
                is_current = 0 if int(t_max_end[:4]) >= max_fy - 1 else 1
                # Current tags win over stale legacy tags; within current, priority index wins.
                return (is_current, idx, t_max_end)

            tag_histories.sort(key=tag_rank)

            for _, _, h in tag_histories:
                for end_str, recs in h.items():
                    if end_str not in chosen_latest:
                        chosen_latest[end_str] = recs[-1]
                        chosen_hist[end_str] = recs

        per_metric_latest[metric_name] = chosen_latest
        per_metric_all_histories[metric_name] = chosen_hist

    # Optional exact accounting fallback for total_liabilities if direct tag is missing.
    lse_hist = extract_tag_facts(us_gaap, "LiabilitiesAndStockholdersEquity", "instant", "USD")
    eq_latest = per_metric_latest.get("stockholders_equity", {})
    tl_latest = per_metric_latest.setdefault("total_liabilities", {})
    for end_str, recs in lse_hist.items():
        if end_str not in tl_latest and end_str in eq_latest:
            lse = recs[-1]
            eq = eq_latest[end_str]
            tl_val = lse["val"] - eq["val"]
            tl_latest[end_str] = {
                "val": tl_val,
                "unit": "USD",
                "end": end_str,
                "fy": int(end_str[:4]),
                "form": lse["form"],
                "filed": lse["filed"],
                "accn": lse["accn"],
                "tag": f"computed:LiabilitiesAndStockholdersEquity-{eq['tag']}",
            }

    anchor_ends = choose_anchor_periods(
        per_metric_latest,
        ["revenue", "net_income", "total_assets", "operating_cash_flow", "stockholders_equity"],
    )

    # Build period objects (newest-first, up to FETCH_YEARS for YoY calculation).
    all_periods: List[Dict[str, Any]] = []
    for end_str in anchor_ends:
        fy = int(end_str[:4])
        metrics: Dict[str, Optional[Dict[str, Any]]] = {}
        for metric_name, _, _, _ in METRIC_SPECS:
            fact = per_metric_latest.get(metric_name, {}).get(end_str)
            metrics[metric_name] = dict(fact) if fact else None

        ocf = metrics.get("operating_cash_flow")
        capex = metrics.get("capex")
        if ocf is not None and capex is not None:
            fcf_val = ocf["val"] - abs(capex["val"])
            latest_filed = max(ocf["filed"], capex["filed"])
            metrics["free_cash_flow"] = {
                "val": fcf_val,
                "unit": "USD",
                "end": end_str,
                "fy": fy,
                "form": ocf["form"],
                "filed": latest_filed,
                "accn": ocf["accn"],
                "tag": "computed:operating_cash_flow-abs(capex)",
            }
        else:
            metrics["free_cash_flow"] = None

        rev_val = metrics["revenue"]["val"] if metrics.get("revenue") else None
        op_val = metrics["operating_income"]["val"] if metrics.get("operating_income") else None
        ni_val = metrics["net_income"]["val"] if metrics.get("net_income") else None

        op_margin = round((op_val / rev_val) * 100.0, 2) if (rev_val and op_val is not None) else None
        net_margin = round((ni_val / rev_val) * 100.0, 2) if (rev_val and ni_val is not None) else None

        all_periods.append(
            {
                "fy": fy,
                "end": end_str,
                "metrics": metrics,
                "yoy_pct": {},
                "margins": {
                    "operating_margin_pct": op_margin,
                    "net_margin_pct": net_margin,
                },
            }
        )

    # Compute YoY % against the prior period (all_periods is newest-first).
    by_fy_map = {p["fy"]: p for p in all_periods}
    for period in all_periods:
        prev = by_fy_map.get(period["fy"] - 1)
        yoy: Dict[str, Optional[float]] = {}
        for m in YOY_METRICS:
            curr_fact = period["metrics"].get(m)
            prev_fact = prev["metrics"].get(m) if prev else None
            yoy[m] = calc_pct_change(
                prev_fact["val"] if prev_fact else None,
                curr_fact["val"] if curr_fact else None,
            )
        period["yoy_pct"] = yoy

    display_periods = all_periods[:DISPLAY_YEARS]

    # Revision / restatement detection:
    # 1) Historical revisions inside SEC companyfacts (same end date & tag, different accn & val).
    revisions: List[Dict[str, Any]] = []
    seen_keys = set()

    def add_revision(entry: Dict[str, Any]) -> None:
        key = (
            entry["ticker"],
            entry["metric"],
            entry["end"],
            entry["old_accn"],
            entry["new_accn"],
        )
        if key in seen_keys:
            return
        seen_keys.add(key)
        revisions.append(entry)

    # Keep any prior snapshot_diff revisions from existing ticker JSON.
    if isinstance(existing_payload, dict):
        for old_rev in existing_payload.get("revisions", []):
            if isinstance(old_rev, dict) and old_rev.get("detection") == "snapshot_diff":
                add_revision(old_rev)

    # Detect SEC internal historical revisions across full companyfacts history (within recent 10 years
    # or the company's reported periods to keep revisions relevant and verifiable).
    min_rev_fy = (display_periods[-1]["fy"] - 2) if display_periods else 2018
    for metric_name, _, _, _ in METRIC_SPECS:
        hist_by_end = per_metric_all_histories.get(metric_name, {})
        for end_str, recs in hist_by_end.items():
            if int(end_str[:4]) < min_rev_fy:
                continue
            if len(recs) < 2:
                continue
            for prev, curr in zip(recs[:-1], recs[1:]):
                if prev["accn"] == curr["accn"]:
                    continue
                if not numbers_differ(prev["val"], curr["val"]):
                    continue
                add_revision(
                    {
                        "ticker": symbol,
                        "metric": metric_name,
                        "fy": int(end_str[:4]),
                        "end": end_str,
                        "old_val": prev["val"],
                        "new_val": curr["val"],
                        "delta_pct": calc_pct_change(prev["val"], curr["val"]),
                        "old_filed": prev["filed"],
                        "new_filed": curr["filed"],
                        "old_accn": prev["accn"],
                        "new_accn": curr["accn"],
                        "tag": curr["tag"],
                        "detection": "sec_history",
                    }
                )

    # 2) Snapshot diff against existing edgar/data/<TICKER>.json (if present).
    if isinstance(existing_payload, dict):
        old_periods_by_end = {
            p["end"]: p for p in existing_payload.get("periods", []) if isinstance(p, dict) and "end" in p
        }
        for new_p in display_periods:
            old_p = old_periods_by_end.get(new_p["end"])
            if not old_p:
                continue
            old_metrics = old_p.get("metrics") or {}
            new_metrics = new_p.get("metrics") or {}
            for m, new_fact in new_metrics.items():
                old_fact = old_metrics.get(m)
                if not isinstance(old_fact, dict) or not isinstance(new_fact, dict):
                    continue
                if old_fact.get("accn") == new_fact.get("accn"):
                    continue
                if not numbers_differ(old_fact.get("val"), new_fact.get("val")):
                    continue
                add_revision(
                    {
                        "ticker": symbol,
                        "metric": m,
                        "fy": new_p["fy"],
                        "end": new_p["end"],
                        "old_val": old_fact["val"],
                        "new_val": new_fact["val"],
                        "delta_pct": calc_pct_change(old_fact["val"], new_fact["val"]),
                        "old_filed": old_fact.get("filed"),
                        "new_filed": new_fact.get("filed"),
                        "old_accn": old_fact.get("accn"),
                        "new_accn": new_fact.get("accn"),
                        "tag": new_fact.get("tag"),
                        "detection": "snapshot_diff",
                    }
                )

    revisions.sort(
        key=lambda r: (r.get("new_filed") or "", r.get("fy") or 0, r.get("metric") or ""),
        reverse=True,
    )

    return {
        "symbol": symbol,
        "name": ticker_cfg["name"],
        "entity_name_sec": entity_name,
        "cik": cik,
        "tier": tier,
        "generated_at": generated_at,
        "source": "SEC EDGAR companyfacts JSON",
        "source_url": f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json",
        "periods": display_periods,
        "revision_count": len(revisions),
        "revisions": revisions,
    }


def strip_ignored(obj: Any, ignore_keys: Tuple[str, ...]) -> Any:
    if isinstance(obj, dict):
        return {k: strip_ignored(v, ignore_keys) for k, v in obj.items() if k not in ignore_keys}
    if isinstance(obj, list):
        return [strip_ignored(item, ignore_keys) for item in obj]
    return obj


def load_json_if_exists(path: pathlib.Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def write_json_if_changed(
    path: pathlib.Path,
    payload: Dict[str, Any],
    ignore_keys: Tuple[str, ...] = ("generated_at",),
) -> Tuple[bool, str]:
    """Write JSON only if semantic fields changed; return (wrote, effective_generated_at)."""
    existing = load_json_if_exists(path)
    if existing is not None:
        if strip_ignored(existing, ignore_keys) == strip_ignored(payload, ignore_keys):
            return False, str(existing.get("generated_at") or payload.get("generated_at") or "")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return True, str(payload.get("generated_at") or "")


def fmt_billions(val: Optional[float]) -> str:
    if val is None:
        return "n/a"
    return f"${val / 1e9:,.2f}B"


def main() -> int:
    generated_at = utc_now_iso()
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    index_entries: List[Dict[str, Any]] = []
    all_revisions: List[Dict[str, Any]] = []
    any_changed = False

    print(f"Fetching SEC EDGAR companyfacts for {len(TICKERS)} tickers...")
    for i, cfg in enumerate(TICKERS):
        if i > 0:
            time.sleep(REQUEST_DELAY_SECONDS)
        symbol = cfg["symbol"]
        cik = cfg["cik"]
        out_path = OUT_DIR / f"{symbol}.json"
        existing = load_json_if_exists(out_path)

        try:
            facts = fetch_companyfacts(cik)
        except Exception as exc:
            print(f"ERROR fetching {symbol} ({cik}): {exc}", file=sys.stderr)
            return 1

        payload = build_ticker_payload(cfg, facts, existing, generated_at)
        wrote, _ = write_json_if_changed(out_path, payload)
        if wrote:
            any_changed = True

        latest = payload["periods"][0] if payload["periods"] else None
        latest_metrics = latest["metrics"] if latest else {}

        def mval(name: str) -> Optional[float]:
            node = latest_metrics.get(name)
            return node["val"] if isinstance(node, dict) else None

        index_entries.append(
            {
                "symbol": symbol,
                "name": cfg["name"],
                "cik": cik,
                "latest_fy": latest["fy"] if latest else None,
                "latest_end": latest["end"] if latest else None,
                "latest_revenue": mval("revenue"),
                "latest_net_income": mval("net_income"),
                "latest_fcf": mval("free_cash_flow"),
                "latest_diluted_eps": mval("diluted_eps"),
                "revisions_detected": payload["revision_count"],
                "url": f"edgar/data/{symbol}.json",
                "tier": cfg["tier"],
            }
        )
        all_revisions.extend(payload["revisions"])

    all_revisions.sort(
        key=lambda r: (r.get("new_filed") or "", r.get("fy") or 0, r.get("ticker") or "", r.get("metric") or ""),
        reverse=True,
    )
    capped_revisions = all_revisions[:DIFF_CAP]

    diffs_payload = {
        "generated_at": generated_at,
        "source": "SEC EDGAR companyfacts JSON",
        "total_revisions_detected": len(all_revisions),
        "returned_count": len(capped_revisions),
        "cap": DIFF_CAP,
        "diffs": capped_revisions,
    }
    diffs_wrote, _ = write_json_if_changed(OUT_DIR / "diffs.json", diffs_payload)
    if diffs_wrote:
        any_changed = True

    index_payload = {
        "generated_at": generated_at,
        "source": "SEC EDGAR companyfacts JSON",
        "cadence": "weekdays_post_close",
        "ticker_count": len(index_entries),
        "revision_count": len(all_revisions),
        "tickers": index_entries,
    }
    idx_wrote, _ = write_json_if_changed(OUT_DIR / "index.json", index_payload)
    if idx_wrote:
        any_changed = True

    meta_payload = {
        "generated_at": generated_at,
        "source": "SEC EDGAR companyfacts JSON",
        "ticker_count": len(index_entries),
        "revision_count": len(all_revisions),
        "cadence": "weekdays_post_close",
        "tickers": [t["symbol"] for t in TICKERS],
        "schema_version": "1.0.0",
    }
    # Use _meta.json (not meta.json) to avoid case-insensitive filesystem collision
    # with the META.json ticker file on Windows/macOS.
    meta_wrote, _ = write_json_if_changed(OUT_DIR / "_meta.json", meta_payload)
    if meta_wrote:
        any_changed = True

    print("")
    print(f"{'Ticker':<7} {'FY':<5} {'End':<11} {'Revenue':>12} {'Net Income':>12} {'FCF':>12} {'EPS':>8} {'Revs':>5} {'Tier':<11}")
    print("-" * 92)
    for row in index_entries:
        eps_str = f"${row['latest_diluted_eps']:.2f}" if isinstance(row["latest_diluted_eps"], (int, float)) else "n/a"
        print(
            f"{row['symbol']:<7} {str(row['latest_fy'] or 'n/a'):<5} {str(row['latest_end'] or 'n/a'):<11} "
            f"{fmt_billions(row['latest_revenue']):>12} {fmt_billions(row['latest_net_income']):>12} "
            f"{fmt_billions(row['latest_fcf']):>12} {eps_str:>8} {row['revisions_detected']:>5} {row['tier']:<11}"
        )
    print("-" * 92)
    print(f"Total revisions detected: {len(all_revisions)} (capped to {len(capped_revisions)} in diffs.json)")
    print(f"Files updated: {'yes' if any_changed else 'no (unchanged)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
