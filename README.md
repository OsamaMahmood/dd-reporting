# dd-report

Customizable, board-ready security reports for [DefectDojo](https://www.defectdojo.org/), driven from the open-source v2 API.

A single Python command generates a clean PDF (and Markdown) report for a product — with metadata that the built-in OSS report doesn't surface: SLA aging, KEV exposure, EPSS, scan-over-scan deltas, formal risk-acceptance, Jira links, and more.

---

## Why?

DefectDojo's built-in reporting has a number of well-known limitations:

- PDF generation often hangs in *Still Running* status on large engagements ([#224](https://github.com/DefectDojo/django-DefectDojo/issues/224), [#10264](https://github.com/DefectDojo/django-DefectDojo/issues/10264))
- The Report Builder only supports predefined widgets — no custom fields, no full templating ([#9107](https://github.com/DefectDojo/django-DefectDojo/issues/9107))
- Scheduled and emailed reports aren't native
- SLA-compliance and remediation-insight dashboards are locked behind DefectDojo Pro
- No native scan-over-scan diff or trend reporting
- Description / mitigation fields render as plain text even when they contain markdown

`dd-report` is a small, fully customizable Python tool that hits the v2 API directly and renders a polished report from a single command. The HTML/CSS template is in your repo — change colors, layout, sections, the whole thing.

---

## Features

### Cover & executive summary
- Product metadata: business criticality, platform, lifecycle, numeric grade
- Org SLA thresholds shown on the cover (Critical / High / Medium / Low)
- Five headline metric cards: Active engagements, Tests, Active findings, **SLA breached**, **KEV (known exploited)** — last two turn red when non-zero
- Severity heatmap (Critical → Info)
- **Top-N riskiest findings** table with a composite risk sort (severity → KEV exposure → EPSS → age)
- **Finding age distribution** broken down by severity (0–30 / 30–90 / 90–180 / 180+ days)
- **Risk acceptance** section with decision, accepted-by, expiration, and accepted-finding table — by default these are excluded from active counts and easy to miss

### Per finding
- Severity chip + KEV / Fix-available badges
- 2-column metadata grid: Severity (S0–S4), SLA status pill, age, discovered, last reviewed, CWE, CVE, CVSSv3, CVSSv4, EPSS score + percentile, scanner confidence, file:line, component@version, service, endpoint count, type
- Markdown-rendered description, severity justification, impact, steps to reproduce, mitigation, references
- **Remediation status**: fix availability + version, planned remediation date, planned remediation version, effort estimate
- **Dynamic evidence** (URL / parameter / payload) for DAST findings
- **Static evidence** (source object / sink object / source file:line) for SAST findings
- *(with `--detailed`)* Affected endpoints table, Jira ticket links with last-sync timestamp, stakeholder notes with author and date

### Per test
- Empty tests still appear with a "No active findings were identified for this test." block — useful for stakeholders who want to confirm coverage
- *(with `--with-history`)* Scan-delta block: latest scan timestamp, branch, commit, build, plus counts of created / reactivated / closed / untouched findings

### Output
- A4 PDF rendered via [WeasyPrint](https://weasyprint.org/) with proper page breaks (rows and finding cards never split across pages), page numbers, and per-page header
- Markdown for diffing in version control or rendering in a wiki

---

## Installation

Requires Python 3.10+ and the WeasyPrint system dependencies (Pango / Cairo).

### macOS
```bash
brew install weasyprint
git clone https://github.com/OsamaMahmood/dd-reporting.git
cd dd-reporting
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Ubuntu / Debian
```bash
sudo apt install python3-pip python3-venv \
  libpango-1.0-0 libpangoft2-1.0-0
git clone https://github.com/OsamaMahmood/dd-reporting.git
cd dd-reporting
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

WeasyPrint's [installation guide](https://doc.courtbouillon.org/weasyprint/stable/first_steps.html) covers other platforms.

---

## Configuration

Copy the example file and fill in your DefectDojo URL and API token:

```bash
cp .env.example .env
$EDITOR .env
```

```dotenv
DD_URL=https://defectdojo.example.com
DD_API_TOKEN=your-api-token-here
```

The token is on your DefectDojo profile page (`/api/v2/key/` or *Profile → API v2 Key*).

---

## Usage

### Quick start

```bash
# Full report — both PDF and Markdown — for product 42
python dd_report.py --product-id 42

# Recommended for stakeholder reports: pulls per-finding detail
# and the scan-delta block
python dd_report.py --product-id 42 --detailed --with-history
```

### Filter to specific tests

`--test` does a case-insensitive substring match against the test title, test type, and scan type. The flag is repeatable; matches are OR-combined. Engagements with zero matching tests are omitted.

```bash
python dd_report.py --product-id 42 --test "SAST"
python dd_report.py --product-id 42 --test "Secret Scan" --test "Trivy"
```

### Force a clean report (no findings shown)

For when you want to share a "currently clean" version of a specific scan type — e.g., for a release deck. Skips the findings API call entirely and renders every in-scope test as if it had no active findings.

```bash
python dd_report.py --product-id 42 --test "Secret Scan" --zero
# writes reports/42-myapp-secret-scan-clean.pdf
```

### Detailed mode

Adds three API calls per finding (parallelized): notes, Jira mappings, endpoint status. Slower but produces a much richer report — useful for tickets/audits.

```bash
python dd_report.py --product-id 42 --detailed
```

### Include scan history

Fetches `test_imports` for each test so the report can show *created / reactivated / closed / untouched* counts since the previous scan.

```bash
python dd_report.py --product-id 42 --with-history
```

### Preview without API access

The `--sample` flag uses bundled mock data to render a fully populated demo report — useful for previewing layout, iterating on the template, or showing the tool to stakeholders.

```bash
python dd_report.py --sample
# writes reports/sample-report.{md,pdf}
```

---

## CLI reference

| Flag | Description |
|---|---|
| `--product-id N` | DefectDojo product ID (required unless `--sample`) |
| `--format md\|pdf\|both` | Output format (default: `both`) |
| `--output DIR` | Output directory (default: `./reports`) |
| `--test NAME` | Repeatable. Case-insensitive substring filter on test title / test type / scan type |
| `--sample` | Use bundled mock data — no API calls |
| `--zero` | Render in-scope tests as if they had zero active findings; output filename gets a `-clean` suffix |
| `--detailed` | Fetch notes, Jira mappings, and endpoint status per finding |
| `--with-history` | Fetch `test_imports` per test for the scan-delta block |

Exit codes: `0` on success, `1` on configuration error or unrecoverable API error.

---

## Architecture

The codebase is intentionally small — five files plus templates.

```
dd_client.py       DefectDojo v2 API wrapper
                   - Token auth, retries on 5xx, 429 Retry-After honored
                   - Pagination (limit/offset)
                   - ThreadPoolExecutor for bounded-concurrency fetches
                   - All endpoints used: products, engagements, tests,
                     findings, test_types, risk_acceptance,
                     sla_configurations, test_imports, endpoint_status,
                     notes, jira_finding_mappings, users, endpoints

dd_report.py       CLI entry point + orchestration
                   - Argument parsing
                   - Sequenced fetches with concurrent fan-out
                   - Sample mode (loads mock_data instead of fetching)

renderer.py        Jinja2 -> Markdown / HTML / PDF
                   - Composite risk sort
                   - Aging buckets
                   - Scan-delta computation
                   - Risk-acceptance resolution
                   - Markdown filter for description fields
                   - WeasyPrint for PDF output

templates/
  report.html.j2   HTML template (also rendered to PDF)
  report.md.j2     Markdown template

mock_data.py       Fixtures used by --sample
```

### Data flow

```
DefectDojo v2 API
        |
        v
  dd_client (paginate, retry, fan out)
        |
        v
  dd_report (orchestrate, build context dict)
        |
        v
  renderer (Jinja2 + markdown filter)
        |
   +----+----+
   v         v
 PDF        MD
```

---

## Customization

The HTML template at [`templates/report.html.j2`](templates/report.html.j2) drives the PDF. All styling is inline CSS at the top — change colors, fonts, page size, page break rules, header/footer.

To swap in your company palette:

1. Edit the CSS color variables at the top of the template (`#0f172a`, `#1e3a8a`, severity colors).
2. Drop a logo into the `.cover` block (file path resolved relative to `templates/` via WeasyPrint's `base_url`, or use a `data:` URL).
3. Iterate quickly with `python dd_report.py --sample` — no API calls needed.

To add a custom section (e.g., a "Top affected components" block):

1. Compute the data in [`renderer.py`](renderer.py)'s `build_context`.
2. Add the section in the templates.
3. Test against `--sample`, then against a real product ID.

---

## DefectDojo API rate limiting

DefectDojo applies [rate limiting on the v2 API](https://docs.defectdojo.com/automation/api/rate_limiting/). This client honors `429 Retry-After` headers and retries with exponential backoff. If you're hitting limits frequently, lower `max_workers` in `DefectDojoClient.__init__` (default `10`).

For very large products (1000+ findings), `--detailed` will trigger 3N parallel calls — consider whether you need it for every run, or only stakeholder-facing exports.

---

## Roadmap

Wishlist items, happy to take PRs:

**Reliability & scale**
- On-disk cache keyed by `(finding_id, last_status_update)` for fast re-runs
- Rich progress bar and per-stage timing
- `--severity-min`, `--max-findings`, `--since DATE` cutoffs

**Distribution**
- Multi-product roll-up: `--product-id 1 --product-id 2 …`
- GitHub Actions / cron templates for scheduled runs
- Email / Slack / Teams delivery
- PR-diff mode: `--compare-engagement A:B`

**Polish**
- Standalone HTML output (drops the WeasyPrint dependency for that path)
- `config.yml` for theme, logo, cover-page customization
- Per-team / per-tag grouping (`--group-by tag:team`)
- CSV / JSON exports for downstream tools

---

## Contributing

The codebase is small and easy to navigate. To get started:

1. `python dd_report.py --sample` — see what the output looks like.
2. Make a change; re-run `--sample` to preview.
3. Open a PR.

Bug reports and feature requests in GitHub Issues are welcome — please include the relevant CLI invocation, anonymized DefectDojo data shape, and the rendered output you got vs. expected.

---

## License

MIT — see [LICENSE](LICENSE).
