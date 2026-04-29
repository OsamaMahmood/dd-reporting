"""DefectDojo product report — CLI entry point.

Usage:
    python dd_report.py --product-id 42
    python dd_report.py --product-id 42 --format md
    python dd_report.py --product-id 42 --format pdf --output ./reports/
    python dd_report.py --product-id 42 --test "SAST Scan" --test "IAC"
    python dd_report.py --product-id 42 --test "Secret Scan" --zero
    python dd_report.py --sample          # demo report with mock data, no API call
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

from dd_client import DefectDojoClient, DefectDojoError
from renderer import build_context, render_markdown, render_pdf


def _slug(name: str) -> str:
    s = re.sub(r"[^\w\s-]", "", name).strip().lower()
    return re.sub(r"[-\s]+", "-", s) or "report"


def _test_matches(test: dict, filters: list[str]) -> bool:
    haystack = " ".join(
        str(test.get(k) or "") for k in ("title", "test_type_name", "scan_type")
    ).lower()
    return any(needle in haystack for needle in filters)


def _resolve_test_type_names(client: DefectDojoClient, tests: list[dict]) -> dict[int, str]:
    names: dict[int, str] = {}
    for test in tests:
        if test.get("test_type_name"):
            tt_id = test.get("test_type")
            if tt_id is not None:
                names[tt_id] = test["test_type_name"]
    for test in tests:
        tt_id = test.get("test_type")
        if tt_id is not None and tt_id not in names:
            try:
                names[tt_id] = client.get_test_type_name(tt_id)
            except DefectDojoError:
                names[tt_id] = f"Test Type {tt_id}"
    return names


def _run_sample(args: argparse.Namespace, test_filters: list[str]) -> int:
    from mock_data import (
        sample_engagements,
        sample_findings_by_test,
        sample_product,
        sample_test_type_names,
        sample_tests_by_engagement,
    )

    args.output.mkdir(parents=True, exist_ok=True)

    product = sample_product()
    engagements = sample_engagements()
    tests_by_engagement = sample_tests_by_engagement()
    findings_by_test = sample_findings_by_test()
    test_type_names = sample_test_type_names()

    if args.zero:
        findings_by_test = {tid: [] for tid in findings_by_test}

    if test_filters:
        kept_engagements = []
        for eng in engagements:
            kept_tests = [
                t for t in tests_by_engagement.get(eng["id"], [])
                if _test_matches(t, test_filters)
            ]
            if kept_tests:
                tests_by_engagement[eng["id"]] = kept_tests
                kept_engagements.append(eng)
        engagements = kept_engagements
        if not engagements:
            print(f"error: no sample tests matched filter {test_filters!r}", file=sys.stderr)
            return 1

    from mock_data import (
        sample_jira_by_finding,
        sample_notes_by_finding,
        sample_risk_acceptances,
        sample_sla_configurations,
        sample_test_imports_by_test,
    )

    context = build_context(
        product=product,
        engagements=engagements,
        tests_by_engagement=tests_by_engagement,
        findings_by_test=findings_by_test,
        test_type_names=test_type_names,
        dd_url="https://defectdojo.example.com",
        test_filters=test_filters,
        sla_configurations=sample_sla_configurations(),
        risk_acceptances=sample_risk_acceptances(),
        notes_by_finding=sample_notes_by_finding(),
        jira_by_finding=sample_jira_by_finding(),
        endpoint_status_by_finding={},
        test_imports_by_test=sample_test_imports_by_test(),
        detailed=True,
        with_history=True,
    )

    base = "sample-report"
    if test_filters:
        base += "-" + _slug("-".join(test_filters))
    if args.zero:
        base += "-clean"

    if args.format in ("md", "both"):
        md_path = args.output / f"{base}.md"
        md_path.write_text(render_markdown(context), encoding="utf-8")
        print(f"✓ markdown → {md_path}", file=sys.stderr)

    if args.format in ("pdf", "both"):
        pdf_path = args.output / f"{base}.pdf"
        try:
            render_pdf(context, pdf_path)
            print(f"✓ pdf → {pdf_path}", file=sys.stderr)
        except OSError as e:
            print(
                f"error: failed to render PDF ({e}). Is WeasyPrint installed? "
                "Try: brew install weasyprint",
                file=sys.stderr,
            )
            return 1

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a DefectDojo product report.")
    parser.add_argument("--product-id", type=int, help="DefectDojo product ID (required unless --sample)")
    parser.add_argument(
        "--format",
        choices=["md", "pdf", "both"],
        default="both",
        help="Output format (default: both)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports"),
        help="Output directory (default: ./reports)",
    )
    parser.add_argument(
        "--test",
        action="append",
        default=None,
        metavar="NAME",
        help=(
            "Limit the report to tests whose title, test type, or scan type "
            "contains this string (case-insensitive). Repeatable."
        ),
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Generate a demo report from mock data (no API call). Useful for previewing layout.",
    )
    parser.add_argument(
        "--zero",
        action="store_true",
        help=(
            "Render the report as if every in-scope test had zero active findings. "
            "Skips the findings API call entirely. Output filename gets a '-clean' suffix."
        ),
    )
    parser.add_argument(
        "--detailed",
        action="store_true",
        help=(
            "Fetch per-finding notes, Jira mappings, and endpoint status. Adds 3 calls per "
            "finding (parallelized). Slower but richer."
        ),
    )
    parser.add_argument(
        "--with-history",
        action="store_true",
        help=(
            "Fetch test_imports per test to render the scan-delta block "
            "(created/closed/reactivated since last scan)."
        ),
    )
    args = parser.parse_args()

    test_filters = [t.strip().lower() for t in (args.test or []) if t.strip()]

    if args.sample:
        return _run_sample(args, test_filters)

    if args.product_id is None:
        parser.error("--product-id is required (or use --sample)")

    load_dotenv()
    dd_url = os.getenv("DD_URL")
    dd_token = os.getenv("DD_API_TOKEN")
    if not dd_url or not dd_token:
        print("error: DD_URL and DD_API_TOKEN must be set in .env", file=sys.stderr)
        return 1

    args.output.mkdir(parents=True, exist_ok=True)

    try:
        client = DefectDojoClient(dd_url, dd_token)

        print(f"→ fetching product {args.product_id}", file=sys.stderr)
        product = client.get_product(args.product_id)
        print(f"  product: {product.get('name')}", file=sys.stderr)

        print("→ fetching active engagements", file=sys.stderr)
        engagements = client.list_active_engagements(args.product_id)
        print(f"  found {len(engagements)} active engagement(s)", file=sys.stderr)

        tests_by_engagement: dict[int, list[dict]] = {}
        findings_by_test: dict[int, list[dict]] = {}
        all_tests: list[dict] = []
        filtered_engagements: list[dict] = []

        for eng in engagements:
            print(f"→ fetching tests for engagement {eng['id']} ({eng.get('name')})", file=sys.stderr)
            tests = client.list_tests(eng["id"])
            if test_filters:
                kept = [t for t in tests if _test_matches(t, test_filters)]
                if not kept:
                    print(
                        f"  skipped — none of {len(tests)} test(s) matched filter",
                        file=sys.stderr,
                    )
                    continue
                print(
                    f"  {len(kept)}/{len(tests)} test(s) matched filter",
                    file=sys.stderr,
                )
                tests = kept
            else:
                print(f"  {len(tests)} test(s)", file=sys.stderr)

            filtered_engagements.append(eng)
            tests_by_engagement[eng["id"]] = tests
            all_tests.extend(tests)
            for test in tests:
                if args.zero:
                    findings_by_test[test["id"]] = []
                    print(
                        f"    test {test['id']} ({test.get('test_type_name') or test.get('scan_type')}): "
                        "rendered as zero findings (--zero)",
                        file=sys.stderr,
                    )
                    continue
                findings = client.list_active_findings(test["id"])
                findings_by_test[test["id"]] = findings
                print(
                    f"    test {test['id']} ({test.get('test_type_name') or test.get('scan_type')}): "
                    f"{len(findings)} active finding(s)",
                    file=sys.stderr,
                )

        if test_filters and not filtered_engagements:
            print(
                f"error: no tests matched filter {test_filters!r} across "
                f"{len(engagements)} active engagement(s)",
                file=sys.stderr,
            )
            return 1

        test_type_names = _resolve_test_type_names(client, all_tests)

        print("→ fetching SLA configurations and risk acceptance", file=sys.stderr)
        try:
            sla_configurations = client.list_sla_configurations()
        except DefectDojoError:
            sla_configurations = []
        try:
            risk_acceptances = client.list_risk_acceptance(args.product_id)
        except DefectDojoError:
            risk_acceptances = []
        print(
            f"  {len(sla_configurations)} SLA config(s), "
            f"{len(risk_acceptances)} risk acceptance(s)",
            file=sys.stderr,
        )

        notes_by_finding: dict[int, list[dict]] = {}
        jira_by_finding: dict[int, list[dict]] = {}
        endpoint_status_by_finding: dict[int, list[dict]] = {}
        if args.detailed and not args.zero:
            all_finding_ids = [
                f["id"] for findings in findings_by_test.values() for f in findings
            ]
            print(
                f"→ fetching detail (notes, jira, endpoint_status) for {len(all_finding_ids)} finding(s)",
                file=sys.stderr,
            )
            notes_results = client.map_concurrent(
                client.list_notes_for_finding, all_finding_ids
            )
            jira_results = client.map_concurrent(
                client.list_jira_mappings, all_finding_ids
            )
            ep_results = client.map_concurrent(
                client.list_endpoint_status_for_finding, all_finding_ids
            )
            for fid, notes, jira, eps in zip(
                all_finding_ids, notes_results, jira_results, ep_results
            ):
                notes_by_finding[fid] = notes
                jira_by_finding[fid] = jira
                endpoint_status_by_finding[fid] = eps

        test_imports_by_test: dict[int, list[dict]] = {}
        if args.with_history:
            test_ids = [t["id"] for t in all_tests]
            print(f"→ fetching test_imports for {len(test_ids)} test(s)", file=sys.stderr)
            imports_results = client.map_concurrent(client.list_test_imports, test_ids)
            for tid, imports in zip(test_ids, imports_results):
                test_imports_by_test[tid] = imports

        context = build_context(
            product=product,
            engagements=filtered_engagements,
            tests_by_engagement=tests_by_engagement,
            findings_by_test=findings_by_test,
            test_type_names=test_type_names,
            dd_url=dd_url,
            test_filters=test_filters,
            sla_configurations=sla_configurations,
            risk_acceptances=risk_acceptances,
            notes_by_finding=notes_by_finding,
            jira_by_finding=jira_by_finding,
            endpoint_status_by_finding=endpoint_status_by_finding,
            test_imports_by_test=test_imports_by_test,
            detailed=args.detailed,
            with_history=args.with_history,
        )

    except DefectDojoError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    base = f"{args.product_id}-{_slug(product.get('name') or 'product')}"
    if test_filters:
        base += "-" + _slug("-".join(test_filters))
    if args.zero:
        base += "-clean"

    if args.format in ("md", "both"):
        md_path = args.output / f"{base}.md"
        md_path.write_text(render_markdown(context), encoding="utf-8")
        print(f"✓ markdown → {md_path}", file=sys.stderr)

    if args.format in ("pdf", "both"):
        pdf_path = args.output / f"{base}.pdf"
        try:
            render_pdf(context, pdf_path)
            print(f"✓ pdf → {pdf_path}", file=sys.stderr)
        except OSError as e:
            print(
                f"error: failed to render PDF ({e}). Is WeasyPrint installed? "
                "Try: brew install weasyprint",
                file=sys.stderr,
            )
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
