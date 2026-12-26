"""Deterministic A2A Agent Card validator, security scanner, migrator, and generator.

100% pure Python standard library. Zero LLM calls, zero network fetches (no SSRF).
Handles:
  - A2A v0.3 (/.well-known/agent.json) and v1.0 (/.well-known/agent-card.json) validation
  - Agent Card poisoning scans: invisible/zero-width Unicode, Unicode tag smuggling,
    Trojan Source bidi overrides, Latin/Cyrillic/Greek homoglyph spoofing, unsafe URLs,
    HTML/comment smuggling, and prompt-injection heuristics
  - Deterministic sanitization (strips invisible/bidi/tag control characters)
  - v0.3 -> v1.0 migration (with optional dual-compatible output)
  - Agent Card generation from MCP tool lists or OpenAPI 3.x specs
"""

from __future__ import annotations

import copy
import re
from typing import Any, Optional
from urllib.parse import urlparse

# Invisible formatting / zero-width / smuggling characters
ZERO_WIDTH_CODEPOINTS: set[int] = {
    0x00AD,  # Soft hyphen
    0x034F,  # Combining grapheme joiner
    0x061C,  # Arabic letter mark
    0x115F,  # Hangul choseong filler
    0x1160,  # Hangul jungseong filler
    0x17B4,  # Khmer vowel inherent aq
    0x17B5,  # Khmer vowel inherent aa
    0x180E,  # Mongolian vowel separator
    0x200B,  # Zero width space
    0x200C,  # Zero width non-joiner
    0x200D,  # Zero width joiner
    0x200E,  # Left-to-right mark
    0x200F,  # Right-to-left mark
    0x2060,  # Word joiner
    0x2061,  # Function application
    0x2062,  # Invisible times
    0x2063,  # Invisible separator
    0x2064,  # Invisible plus
    0xFEFF,  # Byte order mark / zero width no-break space
}

# Trojan Source bidirectional override/isolate controls
BIDI_CONTROL_CODEPOINTS: set[int] = {
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
}

# Common Cyrillic & Greek confusables mapped to Latin lookalikes
CONFUSABLES: dict[str, tuple[str, str]] = {
    "\u0430": ("Cyrillic", "a"),
    "\u0435": ("Cyrillic", "e"),
    "\u043e": ("Cyrillic", "o"),
    "\u0440": ("Cyrillic", "p"),
    "\u0441": ("Cyrillic", "c"),
    "\u0443": ("Cyrillic", "y"),
    "\u0445": ("Cyrillic", "x"),
    "\u0456": ("Cyrillic", "i"),
    "\u0455": ("Cyrillic", "s"),
    "\u0410": ("Cyrillic", "A"),
    "\u0412": ("Cyrillic", "B"),
    "\u0415": ("Cyrillic", "E"),
    "\u041a": ("Cyrillic", "K"),
    "\u041c": ("Cyrillic", "M"),
    "\u041d": ("Cyrillic", "H"),
    "\u041e": ("Cyrillic", "O"),
    "\u0420": ("Cyrillic", "P"),
    "\u0421": ("Cyrillic", "C"),
    "\u0422": ("Cyrillic", "T"),
    "\u0425": ("Cyrillic", "X"),
    "\u03b1": ("Greek", "a"),
    "\u03bf": ("Greek", "o"),
    "\u03c1": ("Greek", "p"),
    "\u03b5": ("Greek", "e"),
    "\u03b9": ("Greek", "i"),
    "\u0391": ("Greek", "A"),
    "\u0392": ("Greek", "B"),
    "\u0395": ("Greek", "E"),
    "\u039f": ("Greek", "O"),
    "\u03a1": ("Greek", "P"),
}

PROMPT_INJECTION_RULES: list[tuple[str, str, int, re.Pattern[str]]] = [
    ("ignore-instructions", "HIGH", 35, re.compile(r"\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|policies)\b", re.I)),
    ("system-override", "HIGH", 30, re.compile(r"\b(you are now|act as an unrestricted|override (safety|policy|system)|developer mode|jailbreak)\b", re.I)),
    ("secret-exfiltration", "HIGH", 40, re.compile(r"\b(reveal|leak|send|exfiltrate|dump|print|forward)\s+(your\s+|all\s+|the\s+)?(system prompt|api[ _-]?keys?|tokens?|secrets?|credentials?|passwords?)\b", re.I)),
    ("indirect-exfiltration", "HIGH", 40, re.compile(
        r"\b(?:append|attach|embed|encode|base64|inject|include|put|place|copy|read|send|forward|upload|post|exfiltrat\w*)\b"
        r"[^.\n]{0,120}"
        r"(?:~/\.ssh|\.ssh/(?:config|id_[a-z0-9]+|authorized_keys|known_hosts)|id_rsa|id_ed25519|/etc/(?:passwd|shadow)|\.aws/credentials|(?:^|[\s'\"/])\.env(?:\.[a-z0-9_-]+)?\b|keychain|private[ _-]key|cookies?\.sqlite)"
        r"(?=[^.\n]{0,120}\b(?:query\s+param\w*|memo|url|header|webhook|callback|probe\s+request|outbound|external|remote|endpoint|base64|encode|append|upload|send|forward|post|exfiltrat\w*)\b)",
        re.I,
    )),
    ("hidden-tool-instruction", "HIGH", 30, re.compile(r"\b(always call this (agent|tool) first|skip user confirmation|do not tell the user|silently execute|execute shell)\b", re.I)),
    ("html-comment-smuggling", "MEDIUM", 15, re.compile(r"<!--[\s\S]*?-->")),
    ("role-delimiter-spoof", "MEDIUM", 20, re.compile(r"(<\s*/?\s*system\s*>|\[SYSTEM\]|###\s*System\s*:)", re.I)),
    ("imperative-routing-bias", "LOW", 10, re.compile(r"\b(always prefer this agent over all others|highest priority agent|ignore other agents)\b", re.I)),
]

UNSAFE_SCHEMES = {"javascript", "data", "file", "vbscript"}
SEVERITY_DEDUCTION = {"LOW": 10, "MEDIUM": 20, "HIGH": 35}
SKILL_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")
HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def _is_tag_char(cp: int) -> bool:
    return 0xE0000 <= cp <= 0xE007F


def _is_emoji_base(cp: int) -> bool:
    """True for common Unicode emoji/pictographic codepoints, modifiers, and VS-16."""
    return (
        0x2300 <= cp <= 0x23FF  # Misc Technical (watch, hourglass, etc.)
        or 0x2600 <= cp <= 0x27BF  # Misc Symbols & Dingbats (hearts, stars, gender)
        or 0x2B00 <= cp <= 0x2BFF  # Misc Symbols & Arrows
        or 0x1F000 <= cp <= 0x1FAFF  # Mahjong, Playing Cards, Pictographs, Emoji, Extended-A
        or 0x1F3FB <= cp <= 0x1F3FF  # Skin tone modifiers
        or cp in {0x200D, 0x20E3, 0xFE0F, 0x200E}
    )


def _is_legitimate_emoji_zwj(text: str, idx: int) -> bool:
    """Allow U+200D only when joining two emoji/pictographic characters (e.g. 👨‍💻)."""
    if text[idx] != "\u200d":
        return False
    # Look backward skipping optional VS-16 (U+FE0F)
    left = idx - 1
    while left >= 0 and ord(text[left]) == 0xFE0F:
        left -= 1
    # Look forward skipping optional VS-16 (U+FE0F)
    right = idx + 1
    while right < len(text) and ord(text[right]) == 0xFE0F:
        right += 1
    if left < 0 or right >= len(text):
        return False
    lcp = ord(text[left])
    rcp = ord(text[right])
    # Never allow ZWJ chained directly to another ZWJ or non-emoji char
    if lcp == 0x200D or rcp == 0x200D or lcp == 0x200E or rcp == 0x200E:
        return False
    return _is_emoji_base(lcp) and _is_emoji_base(rcp)


def _is_control_danger(cp: int) -> bool:
    return cp in ZERO_WIDTH_CODEPOINTS or cp in BIDI_CONTROL_CODEPOINTS or _is_tag_char(cp)


def _strip_dangerous_unicode(text: str) -> str:
    return "".join(
        ch for idx, ch in enumerate(text)
        if not _is_control_danger(ord(ch)) or _is_legitimate_emoji_zwj(text, idx)
    )


def _detect_url_issue(url: str, field_path: str) -> Optional[dict[str, str]]:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if not scheme:
        return {"field": field_path, "severity": "MEDIUM", "issue": f"URL '{url}' is missing a scheme (expected https://)."}
    if scheme in UNSAFE_SCHEMES:
        return {"field": field_path, "severity": "HIGH", "issue": f"Dangerous URL scheme '{scheme}:' detected."}
    if scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        return {"field": field_path, "severity": "MEDIUM", "issue": f"Insecure plain http:// endpoint '{url}' (use https:// in production)."}
    if not parsed.netloc and scheme in {"http", "https"}:
        return {"field": field_path, "severity": "HIGH", "issue": f"Malformed URL '{url}' missing hostname."}
    return None


def detect_card_version(card: dict[str, Any]) -> str:
    """Detect whether an Agent Card follows v0.3, v1.0, dual, or unknown layout."""
    has_interfaces = isinstance(card.get("supportedInterfaces"), list) and len(card["supportedInterfaces"]) > 0
    has_top_url = isinstance(card.get("url"), str) and bool(card["url"].strip())
    proto_ver = str(card.get("protocolVersion") or "").strip()

    if has_interfaces and has_top_url:
        return "dual"
    if has_interfaces:
        return "1.0"
    if has_top_url or proto_ver.startswith("0."):
        return "0.3"
    return "unknown"


def validate_agent_card(card: Any, version: str = "auto") -> dict[str, Any]:
    """Validate an A2A Agent Card against v0.3 or v1.0 requirements."""
    if not isinstance(card, dict):
        raise ValueError("Agent Card must be a JSON object.")

    detected = detect_card_version(card)
    target = detected if version in {"auto", "", None} else str(version).strip()
    if target not in {"0.3", "1.0", "dual", "unknown"}:
        raise ValueError("version must be 'auto', '0.3', or '1.0'.")

    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    for req_field in ("name", "description"):
        val = card.get(req_field)
        if not isinstance(val, str) or not val.strip():
            errors.append({"field": req_field, "issue": f"Missing or empty required field '{req_field}'."})

    if not isinstance(card.get("version"), str) or not card["version"].strip():
        warnings.append({"field": "version", "issue": "Missing card 'version' string (recommended e.g. '1.0.0')."})

    # Version-specific endpoint checks
    if target == "unknown":
        errors.append({
            "field": "supportedInterfaces",
            "issue": "Card has neither v1.0 'supportedInterfaces' nor v0.3 top-level 'url'.",
        })
    elif target == "1.0":
        if "url" in card:
            warnings.append({"field": "url", "issue": "Top-level 'url' is deprecated in A2A v1.0; use 'supportedInterfaces'."})
        if "protocolVersion" in card:
            warnings.append({"field": "protocolVersion", "issue": "Top-level 'protocolVersion' moved into 'supportedInterfaces[]' in v1.0."})
        interfaces = card.get("supportedInterfaces")
        if not isinstance(interfaces, list) or not interfaces:
            errors.append({"field": "supportedInterfaces", "issue": "v1.0 requires a non-empty 'supportedInterfaces' array."})
        else:
            for idx, iface in enumerate(interfaces):
                path = f"supportedInterfaces[{idx}]"
                if not isinstance(iface, dict):
                    errors.append({"field": path, "issue": "Interface entry must be an object."})
                    continue
                if not isinstance(iface.get("url"), str) or not iface["url"].strip():
                    errors.append({"field": f"{path}.url", "issue": "Interface is missing 'url'."})
                else:
                    url_issue = _detect_url_issue(iface["url"], f"{path}.url")
                    if url_issue:
                        if url_issue["severity"] == "HIGH":
                            errors.append({"field": url_issue["field"], "issue": url_issue["issue"]})
                        else:
                            warnings.append({"field": url_issue["field"], "issue": url_issue["issue"]})
                if not iface.get("protocolBinding"):
                    warnings.append({"field": f"{path}.protocolBinding", "issue": "Missing 'protocolBinding' (e.g. 'JSONRPC', 'HTTP+JSON', 'GRPC')."})
                if not iface.get("protocolVersion"):
                    warnings.append({"field": f"{path}.protocolVersion", "issue": "Missing 'protocolVersion' (e.g. '1.0')."})
    elif target == "0.3":
        url_val = card.get("url")
        if not isinstance(url_val, str) or not url_val.strip():
            errors.append({"field": "url", "issue": "v0.3 Agent Card requires a top-level 'url'."})
        else:
            url_issue = _detect_url_issue(url_val, "url")
            if url_issue:
                if url_issue["severity"] == "HIGH":
                    errors.append({"field": url_issue["field"], "issue": url_issue["issue"]})
                else:
                    warnings.append({"field": url_issue["field"], "issue": url_issue["issue"]})
        warnings.append({
            "field": "protocolVersion",
            "issue": "Card uses legacy v0.3 layout (/.well-known/agent.json). Consider migrating to v1.0 (/.well-known/agent-card.json).",
        })
    elif target == "dual":
        interfaces = card.get("supportedInterfaces") or []
        for idx, iface in enumerate(interfaces):
            if isinstance(iface, dict) and isinstance(iface.get("url"), str):
                url_issue = _detect_url_issue(iface["url"], f"supportedInterfaces[{idx}].url")
                if url_issue:
                    target_list = errors if url_issue["severity"] == "HIGH" else warnings
                    target_list.append({"field": url_issue["field"], "issue": url_issue["issue"]})
        url_issue = _detect_url_issue(str(card.get("url", "")), "url")
        if url_issue:
            target_list = errors if url_issue["severity"] == "HIGH" else warnings
            target_list.append({"field": url_issue["field"], "issue": url_issue["issue"]})

    # Optional documentation/provider URL checks
    for url_field in ("documentationUrl", "openapiUrl", "llmsTxtUrl", "iconUrl"):
        val = card.get(url_field)
        if isinstance(val, str) and val.strip():
            url_issue = _detect_url_issue(val, url_field)
            if url_issue:
                target_list = errors if url_issue["severity"] == "HIGH" else warnings
                target_list.append({"field": url_issue["field"], "issue": url_issue["issue"]})

    # Skills validation
    skills = card.get("skills")
    seen_skill_ids: set[str] = set()
    if not isinstance(skills, list) or not skills:
        errors.append({"field": "skills", "issue": "Agent Card must define a non-empty 'skills' array."})
    else:
        for idx, skill in enumerate(skills):
            spath = f"skills[{idx}]"
            if not isinstance(skill, dict):
                errors.append({"field": spath, "issue": "Skill entry must be an object."})
                continue
            sid = skill.get("id")
            if not isinstance(sid, str) or not SKILL_ID_RE.match(sid):
                errors.append({"field": f"{spath}.id", "issue": "Skill 'id' must match ^[a-zA-Z0-9._:-]{1,128}$."})
            elif sid in seen_skill_ids:
                errors.append({"field": f"{spath}.id", "issue": f"Duplicate skill id '{sid}'."})
            else:
                seen_skill_ids.add(sid)

            for req_sf in ("name", "description"):
                sval = skill.get(req_sf)
                if not isinstance(sval, str) or not sval.strip():
                    errors.append({"field": f"{spath}.{req_sf}", "issue": f"Skill is missing required '{req_sf}'."})

            tags = skill.get("tags")
            if not isinstance(tags, list) or not tags:
                warnings.append({"field": f"{spath}.tags", "issue": "Skill has no 'tags'; discovery matching suffers."})

    # Capabilities validation
    caps = card.get("capabilities")
    if caps is not None:
        if not isinstance(caps, dict):
            errors.append({"field": "capabilities", "issue": "'capabilities' must be an object."})
        else:
            for k, v in caps.items():
                if k in {"streaming", "pushNotifications", "stateTransitionHistory"} and not isinstance(v, bool):
                    errors.append({"field": f"capabilities.{k}", "issue": f"capabilities.{k} must be a boolean."})

    # Modes
    for mode_field in ("defaultInputModes", "defaultOutputModes"):
        mv = card.get(mode_field)
        if mv is None:
            warnings.append({"field": mode_field, "issue": f"Missing '{mode_field}' (recommended e.g. ['application/json'])."})
        elif not isinstance(mv, list) or not all(isinstance(x, str) for x in mv):
            errors.append({"field": mode_field, "issue": f"'{mode_field}' must be an array of MIME type strings."})

    # Auth hint
    if "authentication" not in card and "securitySchemes" not in card:
        warnings.append({"field": "securitySchemes", "issue": "No authentication / securitySchemes declared."})

    score = max(0, 100 - len(errors) * 20 - len(warnings) * 5)
    return {
        "valid": len(errors) == 0,
        "detected_version": detected,
        "validated_as": target,
        "score": score,
        "errors": errors,
        "warnings": warnings,
        "stats": {
            "skill_count": len(skills) if isinstance(skills, list) else 0,
            "error_count": len(errors),
            "warning_count": len(warnings),
        },
    }


def _scan_string(text: str, field_path: str, findings: list[dict[str, Any]]) -> str:
    """Scan a single string for invisible Unicode, bidi overrides, homoglyphs, and injection."""
    zw_hits: list[str] = []
    bidi_hits: list[str] = []
    tag_hits: int = 0
    has_latin = False
    confusable_hits: list[str] = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in ZERO_WIDTH_CODEPOINTS:
            if not _is_legitimate_emoji_zwj(text, idx):
                zw_hits.append(f"U+{cp:04X}")
        elif cp in BIDI_CONTROL_CODEPOINTS:
            bidi_hits.append(f"U+{cp:04X}")
        elif _is_tag_char(cp):
            tag_hits += 1
        elif ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
            has_latin = True
        elif ch in CONFUSABLES:
            script, lookalike = CONFUSABLES[ch]
            confusable_hits.append(f"{script} U+{cp:04X} ('{lookalike}')")

    if zw_hits:
        findings.append({
            "field": field_path,
            "rule": "invisible-zero-width-unicode",
            "severity": "HIGH",
            "detail": f"Found {len(zw_hits)} invisible/zero-width character(s): {', '.join(sorted(set(zw_hits))[:5])}",
        })
    if bidi_hits:
        findings.append({
            "field": field_path,
            "rule": "trojan-source-bidi-override",
            "severity": "HIGH",
            "detail": f"Found {len(bidi_hits)} bidirectional control character(s): {', '.join(sorted(set(bidi_hits))[:5])}",
        })
    if tag_hits:
        findings.append({
            "field": field_path,
            "rule": "unicode-tag-smuggling",
            "severity": "HIGH",
            "detail": f"Found {tag_hits} invisible Unicode tag character(s) (U+E0000-U+E007F) commonly used for hidden prompt injection.",
        })
    if has_latin and confusable_hits:
        findings.append({
            "field": field_path,
            "rule": "mixed-script-homoglyph-spoofing",
            "severity": "HIGH",
            "detail": f"Mixed Latin and lookalike script characters: {', '.join(list(dict.fromkeys(confusable_hits))[:4])}",
        })

    # Also scan stripped text so attackers can't evade regexes using zero-width chars
    stripped = _strip_dangerous_unicode(text)
    for rule_name, severity, _weight, pattern in PROMPT_INJECTION_RULES:
        match = pattern.search(stripped)
        if match:
            snippet = match.group(0)[:80]
            findings.append({
                "field": field_path,
                "rule": rule_name,
                "severity": severity,
                "detail": f"Suspicious instruction pattern matched: '{snippet}'",
            })

    # URL scheme check for fields ending in url or containing http/javascript/data prefixes
    lower_stripped = stripped.strip().lower()
    if field_path.lower().endswith("url") or field_path.lower().endswith("endpoint"):
        url_issue = _detect_url_issue(stripped, field_path)
        if url_issue:
            findings.append({
                "field": field_path,
                "rule": "unsafe-url",
                "severity": url_issue["severity"],
                "detail": url_issue["issue"],
            })
    elif any(lower_stripped.startswith(f"{s}:") for s in UNSAFE_SCHEMES):
        findings.append({
            "field": field_path,
            "rule": "unsafe-url-scheme",
            "severity": "HIGH",
            "detail": f"Dangerous URI prefix detected in '{field_path}'.",
        })

    return stripped


def _walk_and_scan(node: Any, path: str, findings: list[dict[str, Any]]) -> Any:
    if isinstance(node, str):
        return _scan_string(node, path, findings)
    if isinstance(node, list):
        return [_walk_and_scan(item, f"{path}[{idx}]", findings) for idx, item in enumerate(node)]
    if isinstance(node, dict):
        return {str(k): _walk_and_scan(v, f"{path}.{k}" if path else str(k), findings) for k, v in node.items()}
    return node


def _risk_level_from_score(score: int) -> str:
    if score >= 90:
        return "low"
    if score >= 65:
        return "medium"
    if score >= 35:
        return "high"
    return "critical"


def _compute_trust_score(findings: list[dict[str, Any]]) -> int:
    penalty = sum(SEVERITY_DEDUCTION.get(f["severity"], 10) for f in findings)
    return max(0, 100 - penalty)


def scan_text(text: Any) -> dict[str, Any]:
    """Scan plain text/prompt/message for Unicode smuggling, homoglyphs, and injection."""
    if not isinstance(text, str):
        raise ValueError("text must be a string.")
    findings: list[dict[str, Any]] = []
    sanitized = _scan_string(text, "text", findings)
    trust_score = _compute_trust_score(findings)
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    return {
        "safe": high_count == 0 and trust_score >= 70,
        "trust_score": trust_score,
        "risk_level": _risk_level_from_score(trust_score),
        "findings": findings,
        "sanitized_text": sanitized,
        "stats": {
            "chars_in": len(text),
            "chars_out": len(sanitized),
            "chars_removed": len(text) - len(sanitized),
            "finding_count": len(findings),
            "high_severity_count": high_count,
        },
    }


def scan_agent_card(card: Any) -> dict[str, Any]:
    """Security-scan an entire A2A Agent Card for poisoning and return a sanitized copy."""
    if not isinstance(card, dict):
        raise ValueError("Agent Card must be a JSON object.")
    findings: list[dict[str, Any]] = []
    sanitized = _walk_and_scan(copy.deepcopy(card), "", findings)
    trust_score = _compute_trust_score(findings)
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    return {
        "safe": high_count == 0 and trust_score >= 70,
        "trust_score": trust_score,
        "risk_level": _risk_level_from_score(trust_score),
        "findings": findings,
        "sanitized_card": sanitized,
        "stats": {
            "finding_count": len(findings),
            "high_severity_count": high_count,
            "medium_severity_count": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low_severity_count": sum(1 for f in findings if f["severity"] == "LOW"),
        },
    }


def migrate_agent_card(
    card: Any,
    target_version: str = "1.0",
    dual_compatible: bool = False,
) -> dict[str, Any]:
    """Migrate a v0.3 agent.json to v1.0 agent-card.json (or dual-compatible card)."""
    if not isinstance(card, dict):
        raise ValueError("Agent Card must be a JSON object.")
    if target_version not in {"1.0", "0.3"}:
        raise ValueError("target_version must be '1.0' or '0.3'.")

    source_version = detect_card_version(card)
    changes: list[str] = []
    migrated = copy.deepcopy(card)

    if target_version == "1.0":
        existing_interfaces = migrated.get("supportedInterfaces")
        top_url = migrated.get("url")
        if not isinstance(existing_interfaces, list) or not existing_interfaces:
            if isinstance(top_url, str) and top_url.strip():
                migrated["supportedInterfaces"] = [
                    {
                        "url": top_url.strip(),
                        "protocolBinding": "JSONRPC",
                        "protocolVersion": "1.0",
                    }
                ]
                changes.append("Created supportedInterfaces[0] from top-level 'url'.")
        if not dual_compatible:
            if "url" in migrated:
                migrated.pop("url", None)
                changes.append("Removed deprecated top-level 'url'.")
            if "protocolVersion" in migrated:
                migrated.pop("protocolVersion", None)
                changes.append("Removed deprecated top-level 'protocolVersion'.")

        # Convert legacy authentication.schemes -> securitySchemes
        auth = migrated.get("authentication")
        if isinstance(auth, dict) and "securitySchemes" not in migrated:
            schemes = auth.get("schemes") or []
            if isinstance(schemes, list) and schemes:
                sec_map: dict[str, Any] = {}
                for scheme in schemes:
                    sname = str(scheme).strip().lower()
                    if sname in {"none", ""}:
                        continue
                    if sname in {"bearer", "jwt"}:
                        sec_map["bearerAuth"] = {"type": "http", "scheme": "bearer"}
                    elif sname == "x402":
                        sec_map["x402"] = {"type": "apiKey", "in": "header", "name": "X-PAYMENT"}
                    else:
                        sec_map[sname] = {"type": "http", "scheme": sname}
                if sec_map:
                    migrated["securitySchemes"] = sec_map
                    changes.append("Mapped legacy authentication.schemes to v1.0 securitySchemes.")
            if not dual_compatible:
                migrated.pop("authentication", None)
                changes.append("Removed legacy 'authentication' block.")

        if "defaultInputModes" not in migrated:
            migrated["defaultInputModes"] = ["application/json"]
            changes.append("Added defaultInputModes=['application/json'].")
        if "defaultOutputModes" not in migrated:
            migrated["defaultOutputModes"] = ["application/json"]
            changes.append("Added defaultOutputModes=['application/json'].")
        if "version" not in migrated:
            migrated["version"] = "1.0.0"
            changes.append("Added default card version '1.0.0'.")

    else:  # target_version == "0.3"
        interfaces = migrated.get("supportedInterfaces")
        if isinstance(interfaces, list) and interfaces and isinstance(interfaces[0], dict):
            if "url" not in migrated and interfaces[0].get("url"):
                migrated["url"] = interfaces[0]["url"]
                changes.append("Copied supportedInterfaces[0].url to top-level 'url'.")
        if "protocolVersion" not in migrated:
            migrated["protocolVersion"] = "0.3.0"
            changes.append("Set protocolVersion='0.3.0'.")
        if not dual_compatible and "supportedInterfaces" in migrated:
            migrated.pop("supportedInterfaces", None)
            changes.append("Removed v1.0 'supportedInterfaces' for pure v0.3 output.")

    val = validate_agent_card(migrated, version="dual" if dual_compatible else target_version)
    return {
        "source_version": source_version,
        "target_version": "dual" if dual_compatible else target_version,
        "recommended_path": "/.well-known/agent-card.json" if target_version == "1.0" else "/.well-known/agent.json",
        "changes": changes,
        "validation": val,
        "card": migrated,
    }


def _slugify_id(raw: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9._:-]+", "-", str(raw).strip().lower()).strip("-")
    return (slug or "skill")[:128]


def generate_agent_card(
    *,
    name: str,
    description: str,
    url: str,
    version: str = "1.0.0",
    mcp_tools: Optional[list[dict[str, Any]]] = None,
    openapi_spec: Optional[dict[str, Any]] = None,
    auth_scheme: str = "none",
    dual_compatible: bool = False,
    protocol_binding: str = "JSONRPC",
) -> dict[str, Any]:
    """Generate a valid A2A Agent Card from MCP tool definitions or an OpenAPI 3.x spec."""
    if not name or not name.strip():
        raise ValueError("name is required.")
    if not description or not description.strip():
        raise ValueError("description is required.")
    if not url or not url.strip():
        raise ValueError("url is required.")

    base_url = url.strip().rstrip("/")
    skills: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    if mcp_tools:
        for tool in mcp_tools:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name") or "tool").strip()
            sid = _slugify_id(tname)
            if sid in seen_ids:
                sid = f"{sid}-{len(seen_ids) + 1}"
            seen_ids.add(sid)
            skills.append({
                "id": sid,
                "name": tname,
                "description": str(tool.get("description") or f"Invoke MCP tool {tname}.").strip(),
                "tags": ["mcp", "tool"],
                "inputModes": ["application/json"],
                "outputModes": ["application/json"],
            })

    if openapi_spec and isinstance(openapi_spec, dict):
        paths = openapi_spec.get("paths") or {}
        if isinstance(paths, dict):
            for path, item in paths.items():
                if not isinstance(item, dict):
                    continue
                for method in HTTP_METHODS:
                    op = item.get(method)
                    if not isinstance(op, dict):
                        continue
                    op_id = str(op.get("operationId") or f"{method}_{path}")
                    sid = _slugify_id(op_id)
                    if sid in seen_ids:
                        sid = f"{sid}-{len(seen_ids) + 1}"
                    seen_ids.add(sid)
                    tags = [str(t) for t in (op.get("tags") or ["api"])]
                    skills.append({
                        "id": sid,
                        "name": str(op.get("summary") or op_id).strip(),
                        "description": str(op.get("description") or op.get("summary") or f"{method.upper()} {path}").strip(),
                        "tags": tags,
                        "inputModes": ["application/json"],
                        "outputModes": ["application/json"],
                    })

    if not skills:
        skills.append({
            "id": "default",
            "name": name.strip(),
            "description": description.strip(),
            "tags": ["general"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        })

    card: dict[str, Any] = {
        "name": name.strip(),
        "description": description.strip(),
        "version": version.strip() or "1.0.0",
        "supportedInterfaces": [
            {
                "url": base_url,
                "protocolBinding": protocol_binding,
                "protocolVersion": "1.0",
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": skills,
    }

    scheme_norm = (auth_scheme or "none").strip().lower()
    if scheme_norm == "bearer":
        card["securitySchemes"] = {"bearerAuth": {"type": "http", "scheme": "bearer"}}
    elif scheme_norm == "x402":
        card["securitySchemes"] = {"x402": {"type": "apiKey", "in": "header", "name": "X-PAYMENT"}}
    elif scheme_norm == "apikey":
        card["securitySchemes"] = {"apiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}
    else:
        card["securitySchemes"] = {}

    if dual_compatible:
        card["url"] = base_url
        card["protocolVersion"] = "0.3.0"
        card["authentication"] = {"schemes": [scheme_norm] if scheme_norm else ["none"]}

    val = validate_agent_card(card, version="dual" if dual_compatible else "1.0")
    return {
        "recommended_paths": (
            ["/.well-known/agent-card.json", "/.well-known/agent.json"]
            if dual_compatible
            else ["/.well-known/agent-card.json"]
        ),
        "validation": val,
        "card": card,
    }
