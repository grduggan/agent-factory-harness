#!/usr/bin/env python3
"""Deterministic 4-Rubric Resume Convergence Engine (Era 3 re-forge for contract-ops).

Scores a Markdown/text resume across four transparent dimensions:
  1. general   -- quantified wins, action verbs, contact block, zero first-person fluff,
                  1-2 page word band, clear section structure, clean whitespace.
  2. job_type  -- late-2026 agentic / harness-engineering keyword coverage.
  3. position  -- must-have coverage for target title (e.g. Principal AI Systems Architect).
  4. company   -- per-JD must-haves + distinctive vocabulary overlap (active when --job passed).

Pure Python 3 stdlib. Deterministic. Zero network. Supports zero-PII tracked templates
via the `[CONTACT_INJECTED_LOCALLY]` marker so personal PII never needs to enter Git.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

DEFAULT_TARGET = 88

# Late-2026 Harness Engineering & Agentic Systems keyword bank
AGENTIC_KEYWORD_BANK: dict[str, int] = {
    "agent|agentic|multi-agent": 5,
    "harness|control plane|orchestrat": 5,
    "llm|large language model": 4,
    "claude|anthropic|gemini|openai": 4,
    "mcp|model context protocol": 4,
    "tool-use|tool use|tool calling|function calling": 3,
    "context engineering|context window|scoped skills|memory": 3,
    "eval|evaluation|evaluator|auditor|benchmark|regression": 4,
    "guardrail|blast-radius|hitl|human-in-the-loop|prompt injection|safety": 4,
    "python": 4,
    "typescript|cloudflare|durable object|worker": 3,
    "autonomous|self-healing|deterministic|fail-closed": 3,
    "async|concurren|parallel|flock|lease": 3,
    "api|sdk|jwt": 3,
    "pipeline|workflow": 3,
    "cost|budget|token|telemetry|observability": 3,
}

DEFAULT_POSITION_MUST_HAVES: dict[str, list[str]] = {
    "principal ai systems architect": [
        "agentic", "harness", "orchestration", "evaluation",
        "guardrail", "python", "architecture", "production",
    ],
    "staff ai systems architect": [
        "agentic", "harness", "orchestration", "evaluation",
        "guardrail", "python", "architecture", "production",
    ],
    "ai agent engineer": [
        "agent", "orchestration", "llm", "python", "api",
        "evaluation", "tool-use", "guardrail",
    ],
    "applied ai engineer": [
        "llm", "python", "api", "evaluation", "deploy",
        "pipeline", "agent", "production",
    ],
    "forward deployed ai architect": [
        "architecture", "deploy", "python", "api", "llm",
        "integration", "agent", "production",
    ],
    "agentic workflow engineer": [
        "agent", "workflow", "orchestration", "automation",
        "python", "api", "pipeline", "mcp",
    ],
    "_default": [
        "agent", "llm", "python", "api", "orchestration",
        "evaluation", "guardrail", "deploy",
    ],
}

WEIGHTS_FULL = {"general": 0.25, "job_type": 0.30, "position": 0.25, "company": 0.20}
WEIGHTS_NO_COMPANY = {"general": 0.34, "job_type": 0.40, "position": 0.26}

ACTION_VERBS = {
    "built", "designed", "architected", "engineered", "shipped", "led",
    "delivered", "automated", "implemented", "developed", "created",
    "orchestrated", "deployed", "wired", "scaled", "reduced", "increased",
    "drove", "owned", "launched", "integrated", "optimized", "migrated",
    "enforced", "unified", "hardened", "codified", "established",
}
FIRST_PERSON_FLUFF = re.compile(
    r"\b(i am|i'm|i have|i was|i think|i feel|my goal|i believe)\b", re.IGNORECASE
)
STOPWORDS = {
    "with", "this", "that", "they", "have", "will", "your", "from", "their",
    "team", "work", "role", "able", "must", "should", "experience", "years",
    "strong", "well", "into", "across", "using", "about", "more", "such",
    "also", "what", "when", "make", "looking", "build", "building", "seeking",
}


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower())


def _word_count(text: str) -> int:
    return len(re.findall(r"[A-Za-z0-9'\-]+", text or ""))


def _term_hit(haystack_norm: str, term: str) -> bool:
    for alt in term.split("|"):
        alt = alt.strip()
        if alt and alt in haystack_norm:
            return True
    return False


def score_general(resume_text: str) -> tuple[float, dict[str, Any], list[str]]:
    n = _norm(resume_text)
    wc = _word_count(resume_text)
    sub: dict[str, float] = {}
    gaps: list[str] = []

    quant = len(
        re.findall(
            r"\b\d[\d,\.]*\s*(%|k\b|x\b|\+|hr|hours?|years?|sessions?|loc|lines|agents?|skills?|services?|daemons?|domains?|adrs?|factories|tests?)",
            n,
        )
    )
    quant += len(re.findall(r"\$\s?\d", n))
    if quant >= 4:
        sub["quantified"] = 100
    elif quant >= 2:
        sub["quantified"] = 70
        gaps.append("general: add 1-2 more QUANTIFIED results (numbers/%, scale, $, throughput).")
    else:
        sub["quantified"] = 35
        gaps.append("general: resume is thin on QUANTIFIED achievements -- add concrete numbers to top bullets.")

    verbs_present = sum(1 for v in ACTION_VERBS if re.search(r"\b" + re.escape(v) + r"\b", n))
    if verbs_present >= 6:
        sub["action_verbs"] = 100
    elif verbs_present >= 3:
        sub["action_verbs"] = 75
        gaps.append("general: lead more bullets with strong ACTION VERBS (architected / engineered / shipped / enforced).")
    else:
        sub["action_verbs"] = 40
        gaps.append("general: too few action verbs -- rewrite bullets to start with built/architected/shipped.")

    has_template_contact = "[CONTACT_INJECTED_LOCALLY]" in (resume_text or "")
    has_email = bool(re.search(r"[\w.\-]+@[\w\-]+\.\w+", resume_text or ""))
    has_phone = bool(re.search(r"\d{3}[.\-\s]?\d{3}[.\-\s]?\d{4}", resume_text or ""))
    if has_template_contact or (has_email and has_phone):
        sub["contact"] = 100
    elif has_email or has_phone:
        sub["contact"] = 60
        gaps.append("general: contact block incomplete -- include email + phone (or [CONTACT_INJECTED_LOCALLY] for templates).")
    else:
        sub["contact"] = 0
        gaps.append("general: no contact block detected -- add contact line or [CONTACT_INJECTED_LOCALLY].")

    fluff = len(FIRST_PERSON_FLUFF.findall(resume_text or ""))
    if fluff == 0:
        sub["no_fluff"] = 100
    elif fluff <= 2:
        sub["no_fluff"] = 70
        gaps.append("general: remove first-person fluff ('I am' / 'I believe') -- use crisp implied-subject bullets.")
    else:
        sub["no_fluff"] = 35
        gaps.append("general: heavy first-person prose detected -- convert to crisp implied-subject bullets.")

    if 350 <= wc <= 950:
        sub["length"] = 100
    elif wc < 350:
        sub["length"] = 55
        gaps.append(f"general: resume is SHORT ({wc}w) -- target 350-950 words (1-2 pages).")
    else:
        sub["length"] = 60
        gaps.append(f"general: resume is LONG ({wc}w) -- trim toward <=950 words (2 pages max).")

    headers = len(
        re.findall(
            r"(?im)^\s*#{0,3}\s*(experience|skills|projects|summary|education|selected|technical|core|architecture)\b",
            resume_text or "",
        )
    )
    if headers >= 3:
        sub["structure"] = 100
    elif headers >= 1:
        sub["structure"] = 70
        gaps.append("general: add clear SECTION HEADERS (Summary / Core Skills / Architecture & Projects / Experience).")
    else:
        sub["structure"] = 40
        gaps.append("general: no clear section structure detected.")

    double_space = len(re.findall(r"[^\n] {2,}[^\n]", resume_text or ""))
    if double_space <= 2:
        sub["spacing"] = 100
    else:
        sub["spacing"] = 80
        gaps.append(f"general: {double_space} double-space spots -- tidy whitespace.")

    unresolved = re.findall(r"\[(?:CLIPBOARD|VERIFY):[^\]]+\]", resume_text or "")
    score = round(sum(sub.values()) / len(sub), 1)
    return score, {**sub, "word_count": wc, "unresolved_clipboard_markers": unresolved}, gaps


def score_job_type(resume_text: str) -> tuple[float, dict[str, Any], list[str]]:
    n = _norm(resume_text)
    total_w = sum(AGENTIC_KEYWORD_BANK.values())
    got_w = 0
    missing: list[str] = []
    for term, w in AGENTIC_KEYWORD_BANK.items():
        if _term_hit(n, term):
            got_w += w
        else:
            missing.append(term.split("|")[0])
    score = round(100.0 * got_w / total_w, 1) if total_w else 0.0
    gaps: list[str] = []
    if score < 90 and missing:
        gaps.append("job_type: missing agentic-domain terms (add only where TRUE): " + ", ".join(missing[:8]))
    return score, {"keyword_weight_pct": score, "missing_terms": missing}, gaps


def _must_haves_for(title: str | None, job: dict[str, Any] | None) -> list[str]:
    if job and isinstance(job.get("must_haves"), list) and job["must_haves"]:
        return [str(x).lower() for x in job["must_haves"]]
    key = _norm(title or "").strip()
    return DEFAULT_POSITION_MUST_HAVES.get(key, DEFAULT_POSITION_MUST_HAVES["_default"])


def score_position(resume_text: str, title: str | None, job: dict[str, Any] | None) -> tuple[float, dict[str, Any], list[str]]:
    n = _norm(resume_text)
    must = _must_haves_for(title, job)
    if not must:
        return 100.0, {"note": "no must-haves defined"}, []
    hit = [m for m in must if _term_hit(n, m)]
    miss = [m for m in must if not _term_hit(n, m)]
    score = round(100.0 * len(hit) / len(must), 1)
    gaps: list[str] = []
    if miss:
        gaps.append(f"position[{title or 'default'}]: resume missing must-have(s): {', '.join(miss)}")
    return score, {"covered": hit, "missing": miss, "of": len(must)}, gaps


def score_company(resume_text: str, job: dict[str, Any] | None) -> tuple[float | None, dict[str, Any], list[str]]:
    if not job:
        return None, {"note": "N/A -- no job JSON supplied"}, []
    jd = str(job.get("description") or job.get("jd") or "")
    jd_must = [str(x).lower() for x in (job.get("must_haves") or [])]
    if not jd and not jd_must:
        return None, {"note": "N/A -- job JSON has no description/must_haves"}, []

    n = _norm(resume_text)
    gaps: list[str] = []
    parts: list[float] = []

    if jd_must:
        hit = [m for m in jd_must if _term_hit(n, m)]
        miss = [m for m in jd_must if not _term_hit(n, m)]
        cov = 100.0 * len(hit) / len(jd_must)
        parts.append(cov)
        if miss:
            gaps.append(f"company[{job.get('company', '?')}]: tailor resume to include JD must-have(s): {', '.join(miss)}")

    if jd:
        jd_norm = _norm(jd)
        jd_terms = {t for t in re.findall(r"[a-z][a-z\-]{3,}", jd_norm) if t not in STOPWORDS}
        if jd_terms:
            overlap = sum(1 for t in jd_terms if t in n)
            ov = 100.0 * overlap / len(jd_terms)
            parts.append(ov)
            if ov < 35:
                gaps.append(
                    f"company[{job.get('company', '?')}]: low overlap ({ov:.1f}%) with JD language -- mirror more of its vocabulary."
                )

    if not parts:
        return None, {"note": "N/A -- nothing scorable in job JSON"}, []
    score = round(sum(parts) / len(parts), 1)
    return score, {"company": job.get("company"), "parts": [round(p, 1) for p in parts]}, gaps


def score_resume(resume_text: str, title: str = "Principal AI Systems Architect", job: dict[str, Any] | None = None) -> dict[str, Any]:
    g_s, g_d, g_gaps = score_general(resume_text)
    jt_s, jt_d, jt_gaps = score_job_type(resume_text)
    p_s, p_d, p_gaps = score_position(resume_text, title, job)
    c_s, c_d, c_gaps = score_company(resume_text, job)

    dims: dict[str, float] = {"general": g_s, "job_type": jt_s, "position": p_s}
    if c_s is not None:
        dims["company"] = c_s
        weights = WEIGHTS_FULL
    else:
        weights = WEIGHTS_NO_COMPANY

    total = round(sum(dims[k] * weights[k] for k in dims), 1)
    return {
        "total": total,
        "dimensions": dims,
        "weights": {k: weights[k] for k in dims},
        "detail": {"general": g_d, "job_type": jt_d, "position": p_d, "company": c_d},
        "gaps": g_gaps + jt_gaps + p_gaps + c_gaps,
        "title": title,
        "company": (job or {}).get("company") if job else None,
        "unresolved_clipboard_count": len(g_d.get("unresolved_clipboard_markers", [])),
    }


def append_ledger(ledger_path: Path, row: dict[str, Any]) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def print_report(result: dict[str, Any], target: int, ledger_path: Path | None) -> None:
    print("=" * 64)
    print(f"RESUME SCORE -- {result.get('title', '')}")
    if result.get("company"):
        print(f"Targeted at company: {result['company']}")
    print("=" * 64)
    for dim, sc in result["dimensions"].items():
        w = result["weights"][dim]
        bar = "#" * int(sc / 5)
        print(f"  {dim:<10} {sc:>5}  (w={w:.2f})  {bar}")
    print("-" * 64)
    verdict = "CONVERGED PASS" if result["total"] >= target else "BELOW TARGET"
    print(f"  {'TOTAL':<10} {result['total']:>5}   target {target}   => {verdict}")
    if result["unresolved_clipboard_count"]:
        print(f"  [CLIPBOARD] {result['unresolved_clipboard_count']} unresolved marker(s) awaiting Onboarding Clipboard answers")
    print("=" * 64)
    if result["gaps"]:
        print("\nGAP REPORT:")
        for idx, gp in enumerate(result["gaps"], 1):
            print(f"  {idx}. {gp}")
    else:
        print("\nNo gaps. Resume is at or above target on every dimension.")
    if ledger_path:
        print(f"\nLedger: {ledger_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="4-rubric deterministic resume convergence engine.")
    parser.add_argument("--resume", required=True, help="Path to resume Markdown/text file.")
    parser.add_argument("--job", default=None, help="Optional job JSON path (company, title, must_haves, description).")
    parser.add_argument("--title", default=None, help="Target role title override.")
    parser.add_argument("--target", type=int, default=DEFAULT_TARGET, help=f"Convergence target (default {DEFAULT_TARGET}).")
    parser.add_argument("--ledger", default=None, help="Optional JSONL ledger path (use gitignored intake/ for live runs).")
    parser.add_argument("--report", action="store_true", help="Print full score table and gap list.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    resume_path = Path(args.resume)
    resume_text = resume_path.read_text(encoding="utf-8")
    job = json.loads(Path(args.job).read_text(encoding="utf-8")) if args.job else None
    use_title = args.title or (job or {}).get("title") or "Principal AI Systems Architect"

    result = score_resume(resume_text, title=use_title, job=job)
    converged = result["total"] >= args.target

    ledger_path = Path(args.ledger) if args.ledger else None
    if ledger_path:
        append_ledger(
            ledger_path,
            {
                "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "resume": resume_path.name,
                "title": use_title,
                "company": result["company"],
                "total": result["total"],
                "target": args.target,
                "converged": converged,
                "dimensions": result["dimensions"],
                "n_gaps": len(result["gaps"]),
            },
        )

    if args.json:
        print(json.dumps({**result, "target": args.target, "converged": converged}, indent=2))
    elif args.report:
        print_report(result, args.target, ledger_path)
    else:
        status = "CONVERGED" if converged else "BELOW"
        print(f"TOTAL {result['total']} / target {args.target} -> {status}")

    return 0 if converged else 1


if __name__ == "__main__":
    raise SystemExit(main())
