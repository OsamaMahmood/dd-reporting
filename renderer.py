"""Render report context to Markdown / HTML / PDF."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import markdown as md_lib
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
TEMPLATE_DIR = Path(__file__).parent / "templates"
TOP_RISK_LIMIT = 10


def _risk_key(finding: dict) -> tuple:
    """Composite risk: severity → KEV → EPSS desc → age desc → S-rank."""
    sev = SEVERITY_ORDER.get(finding.get("severity") or "Info", 5)
    kev = 0 if finding.get("known_exploited") else 1
    epss = -float(finding.get("epss_score") or 0.0)
    age = -int(finding.get("age") or 0)
    num_rank = {"S0": 0, "S1": 1, "S2": 2, "S3": 3, "S4": 4}.get(
        finding.get("numerical_severity") or "", 5
    )
    return (sev, kev, epss, age, num_rank)


def _sla_status(finding: dict) -> dict:
    """Compute display-friendly SLA status from raw fields."""
    days = finding.get("sla_days_remaining")
    expiry = finding.get("sla_expiration_date")
    if days is None and not expiry:
        return {"label": "No SLA", "css": "sla-none", "days": None}
    if days is None:
        return {"label": "Active", "css": "sla-ok", "days": None}
    if days < 0:
        return {"label": f"BREACHED by {abs(days)}d", "css": "sla-breach", "days": days}
    if days <= 7:
        return {"label": f"Due in {days}d", "css": "sla-warn", "days": days}
    return {"label": f"On track ({days}d left)", "css": "sla-ok", "days": days}


def _enrich_finding(f: dict) -> dict:
    """Add computed fields to a finding for the templates."""
    enriched = dict(f)
    enriched["sla"] = _sla_status(f)
    enriched["epss_pct"] = (
        round(f["epss_score"] * 100, 1) if f.get("epss_score") is not None else None
    )
    enriched["epss_percentile_pct"] = (
        round(f["epss_percentile"] * 100, 1) if f.get("epss_percentile") is not None else None
    )
    enriched["endpoint_count"] = len(f.get("endpoints") or [])
    enriched["has_dast_evidence"] = bool(
        f.get("url") or f.get("param") or f.get("payload")
    )
    enriched["has_sast_evidence"] = bool(
        f.get("sast_source_file_path") or f.get("sast_source_object")
    )
    return enriched


AGE_BUCKETS = [(0, 30, "0–30 days"), (30, 90, "30–90 days"), (90, 180, "90–180 days"), (180, 10**9, "180+ days")]


def _scan_delta(imports: list[dict]) -> dict | None:
    """Summarize the most recent test_import action set vs. the prior import."""
    if not imports:
        return None
    sorted_imports = sorted(imports, key=lambda i: i.get("created") or "", reverse=True)
    latest = sorted_imports[0]
    actions = latest.get("test_import_finding_action_set") or []
    counts = {"created": 0, "closed": 0, "reactivated": 0, "untouched": 0}
    for a in actions:
        action = (a.get("action") or "").lower()
        if action in counts:
            counts[action] += 1
    counts["total_imports"] = len(imports)
    counts["latest_at"] = latest.get("created")
    counts["latest_build"] = latest.get("build_id")
    counts["latest_commit"] = latest.get("commit_hash")
    counts["latest_branch"] = latest.get("branch_tag")
    return counts


def _aging_buckets(findings: list[dict]) -> list[dict]:
    rows = []
    for lo, hi, label in AGE_BUCKETS:
        bucket = [f for f in findings if (f.get("age") or 0) >= lo and (f.get("age") or 0) < hi]
        sev = {k: 0 for k in SEVERITY_ORDER}
        for f in bucket:
            s = f.get("severity") or "Info"
            if s in sev:
                sev[s] += 1
        rows.append({"label": label, "total": len(bucket), "severity": sev})
    return rows


def _resolve_risk_acceptance(
    risk_acceptances: list[dict],
    finding_id_to_meta: dict[int, dict],
) -> list[dict]:
    out = []
    for ra in risk_acceptances:
        finding_ids = ra.get("accepted_findings") or []
        items = []
        for fid in finding_ids:
            meta = finding_id_to_meta.get(fid)
            if meta:
                items.append({"id": fid, **meta})
        out.append(
            {
                "id": ra.get("id"),
                "name": ra.get("name") or f"Risk acceptance {ra.get('id')}",
                "decision": ra.get("decision") or "Accept",
                "decision_details": ra.get("decision_details") or "",
                "recommendation": ra.get("recommendation") or "",
                "recommendation_details": ra.get("recommendation_details") or "",
                "accepted_by": ra.get("accepted_by") or ra.get("owner") or "",
                "expiration_date": ra.get("expiration_date"),
                "expiration_date_handled": ra.get("expiration_date_handled"),
                "created": ra.get("created"),
                "findings": items,
                "finding_count": len(finding_ids),
            }
        )
    return out


def build_context(
    product: dict,
    engagements: list[dict],
    tests_by_engagement: dict[int, list[dict]],
    findings_by_test: dict[int, list[dict]],
    test_type_names: dict[int, str],
    dd_url: str,
    test_filters: list[str] | None = None,
    sla_configurations: list[dict] | None = None,
    risk_acceptances: list[dict] | None = None,
    notes_by_finding: dict[int, list[dict]] | None = None,
    jira_by_finding: dict[int, list[dict]] | None = None,
    endpoint_status_by_finding: dict[int, list[dict]] | None = None,
    test_imports_by_test: dict[int, list[dict]] | None = None,
    detailed: bool = False,
    with_history: bool = False,
) -> dict[str, Any]:
    notes_by_finding = notes_by_finding or {}
    jira_by_finding = jira_by_finding or {}
    endpoint_status_by_finding = endpoint_status_by_finding or {}
    test_imports_by_test = test_imports_by_test or {}

    severity_totals = {k: 0 for k in SEVERITY_ORDER}
    test_count = 0
    finding_count = 0
    kev_count = 0
    sla_breach_count = 0
    all_enriched: list[dict] = []
    finding_meta: dict[int, dict] = {}

    eng_views = []
    for eng in engagements:
        tests = tests_by_engagement.get(eng["id"], [])
        test_views = []
        for test in tests:
            test_count += 1
            raw_findings = findings_by_test.get(test["id"], [])
            findings = sorted(
                (_enrich_finding(f) for f in raw_findings),
                key=_risk_key,
            )
            for f in findings:
                sev = f.get("severity") or "Info"
                if sev in severity_totals:
                    severity_totals[sev] += 1
                finding_count += 1
                if f.get("known_exploited"):
                    kev_count += 1
                if f.get("sla", {}).get("css") == "sla-breach":
                    sla_breach_count += 1
                f["_test_id"] = test["id"]
                f["_test_name"] = (
                    test.get("test_type_name")
                    or test_type_names.get(test.get("test_type"), "Unknown")
                )
                f["_engagement_name"] = eng.get("name") or f"Engagement {eng['id']}"
                f["notes"] = notes_by_finding.get(f["id"], []) if detailed else []
                f["jira"] = jira_by_finding.get(f["id"], []) if detailed else []
                f["endpoint_status"] = (
                    endpoint_status_by_finding.get(f["id"], []) if detailed else []
                )
                all_enriched.append(f)
                finding_meta[f["id"]] = {
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                    "_test_name": f["_test_name"],
                    "_engagement_name": f["_engagement_name"],
                }

            scan_delta = _scan_delta(test_imports_by_test.get(test["id"], [])) if with_history else None
            test_views.append(
                {
                    "id": test["id"],
                    "title": test.get("title") or "",
                    "scan_type": test.get("scan_type") or "",
                    "test_type_name": test.get("test_type_name")
                    or test_type_names.get(test.get("test_type"), "Unknown"),
                    "target_start": test.get("target_start"),
                    "target_end": test.get("target_end"),
                    "branch_tag": test.get("branch_tag"),
                    "commit_hash": test.get("commit_hash"),
                    "build_id": test.get("build_id"),
                    "version": test.get("version"),
                    "findings": findings,
                    "finding_count": len(findings),
                    "scan_delta": scan_delta,
                }
            )
        eng_views.append(
            {
                "id": eng["id"],
                "name": eng.get("name") or f"Engagement {eng['id']}",
                "description": eng.get("description") or "",
                "status": eng.get("status") or "",
                "version": eng.get("version") or "",
                "target_start": eng.get("target_start"),
                "target_end": eng.get("target_end"),
                "branch_tag": eng.get("branch_tag"),
                "commit_hash": eng.get("commit_hash"),
                "build_id": eng.get("build_id"),
                "engagement_type": eng.get("engagement_type"),
                "tests": test_views,
                "test_count": len(test_views),
            }
        )

    top_risk = sorted(all_enriched, key=_risk_key)[:TOP_RISK_LIMIT]
    aging = _aging_buckets(all_enriched)
    risk_acceptance_view = _resolve_risk_acceptance(risk_acceptances or [], finding_meta)

    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dd_url": dd_url.rstrip("/"),
        "product": product,
        "engagements": eng_views,
        "test_filters": test_filters or [],
        "sla_configurations": sla_configurations or [],
        "risk_acceptances": risk_acceptance_view,
        "aging": aging,
        "detailed": detailed,
        "with_history": with_history,
        "totals": {
            "engagements": len(eng_views),
            "tests": test_count,
            "findings": finding_count,
            "severity": severity_totals,
            "kev": kev_count,
            "sla_breach": sla_breach_count,
            "risk_accepted": sum(ra["finding_count"] for ra in risk_acceptance_view),
        },
        "top_risk": top_risk,
    }


_MD = md_lib.Markdown(
    extensions=["extra", "sane_lists", "nl2br"],
    output_format="html5",
)


def _md_filter(text: str | None) -> Markup:
    if not text:
        return Markup("")
    _MD.reset()
    return Markup(_MD.convert(str(text)))


def _fmt_date(value: str | None) -> str:
    if not value:
        return "—"
    return str(value).split("T")[0]


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["fmt_date"] = _fmt_date
    env.filters["md"] = _md_filter
    return env


def render_markdown(context: dict) -> str:
    return _env().get_template("report.md.j2").render(**context)


def render_html(context: dict) -> str:
    return _env().get_template("report.html.j2").render(**context)


def render_pdf(context: dict, out_path: Path) -> None:
    from weasyprint import HTML  # imported lazily — system deps required

    html = render_html(context)
    HTML(string=html, base_url=str(TEMPLATE_DIR)).write_pdf(str(out_path))
