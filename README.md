# State of Detection Engineering 2026 — Open Dataset

Companion empirical dataset for [RuleCheck](https://rulecheck.io)'s **[State of Detection Engineering 2026](https://rulecheck.io/state-of-detection-engineering-2026)** report. This repository publishes the tabular metrics, verified SQL ledger, repository inventory, and classification manifests behind the study of **50,356 live rules across 41 active public detection and hunting repositories** (within a 61-repository detection/hunting baseline and 71-repository tracked superset) observed commit by commit from **2026-01-01 00:00 UTC** (inclusive) to **2026-12-01 00:00 UTC** (exclusive).

- **Read the Report (HTML):** [rulecheck.io/state-of-detection-engineering-2026](https://rulecheck.io/state-of-detection-engineering-2026) ([Key findings](https://rulecheck.io/state-of-detection-engineering-2026#findings) · [Practical recommendations](https://rulecheck.io/state-of-detection-engineering-2026#planning) · [Methodology & scope](https://rulecheck.io/state-of-detection-engineering-2026#data) · [Glossary](https://rulecheck.io/state-of-detection-engineering-2026#glossary))
- **Web Appendices (HTML):** [Appendix A: Numbers Ledger](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-a) · [Appendix B: Tables & Manifests](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-b) · [Appendix C: Tracked Repositories](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-c)
- **Methodology:** [`METHOD.md`](METHOD.md) · **Data Package Registry:** [`datapackage.json`](datapackage.json)
- **Version:** `1.0.0` ([`CHANGELOG.md`](CHANGELOG.md)) · **Data Licence:** [`CC BY 4.0`](LICENSE)

---

## Repository Structure

| Path | Contents |
|---|---|
| [`numbers.csv`](numbers.csv) | All **116** report statistics (`key`, `chapter`, `displayed`, `raw`, `format`, `tables`, and executable DuckDB `sql`; rendered in [Appendix A](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-a)) |
| [`repositories.json`](repositories.json) | Inventory of all **71** tracked repositories with GitHub URLs, pinned head commits, primary rule languages, rule counts, and 2026 activity flags (rendered in [Appendix C](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-c)) |
| [`tables/`](tables/) | **89** CSV tables backing all eight chapters of the [HTML report](https://rulecheck.io/state-of-detection-engineering-2026) and indexed in [Appendix B](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-b) |
| [`manifests/`](manifests/) | **5** curated YAML classification manifests (CI checks, CVE disclosure overrides, telemetry families, licences, publisher domains; indexed in [Appendix B](https://rulecheck.io/state-of-detection-engineering-2026/appendix#appendix-b)) |
| [`datapackage.json`](datapackage.json) | Frictionless Data Package v1 descriptor indexing every published resource |
| [`METHOD.md`](METHOD.md) | Study methodology: cohort definitions, commit reconciliation, quality checks, and publication boundaries |
| [`CHANGELOG.md`](CHANGELOG.md) | Dataset release notes |
| [`LICENSE`](LICENSE) | Creative Commons Attribution 4.0 International (CC BY 4.0) licence and third-party terms notice |

---

## Cohorts, Filtering, and Schema Conventions

Several tables include rows for all tracked repositories so downstream analysts can inspect both active and inactive ecosystems. Filter explicitly by cohort when reproducing report figures:

- **Active detection and hunting corpus (`41` repositories, `50,356` live rules on 2026-12-01):** Repositories in [`tables/baseline_2026_start.csv`](tables/baseline_2026_start.csv) where `active_in_2026 = true` (`content IN ('detection', 'hunting')` with at least one substantive detection content update in 2026). All 2026 activity, CVE/ATT&CK response, telemetry, pull-request, CI, licensing, static quality, and citation metrics in the report use this cohort so inactive archives do not skew current operational measurements.
- **Inactive detection and hunting repositories (`20` repositories, `46,947` frozen live rules):** Repositories in [`tables/baseline_2026_start.csv`](tables/baseline_2026_start.csv) where `active_in_2026 = false` (zero substantive detection changes during 2026). Reported separately in [Chapter 1](https://rulecheck.io/state-of-detection-engineering-2026#ch1)'s dormancy analysis.
- **Auxiliary reference repositories (`10` repositories; `71` total in [`repositories.json`](repositories.json)):** Vulnerability scanner templates (`nuclei`), attack-emulation tests (`atomic`), indicator feeds, assistant plugins, and non-rule catalogs (`content NOT IN ('detection', 'hunting')`), included only where explicitly cross-referenced (such as cross-repository citation targets).

### Common Keys and Conventions

- **`repo`:** Stable repository slug matching `id` in [`repositories.json`](repositories.json) and joining across all CSV tables.
- **`snapshot`:** Monthly UTC boundary (`2026-01-01` through `2026-12-01`). Period-close cross-sections filter to `snapshot = '2026-12-01'`.
- **`(repo, rule_file, key)` / `(repo, path, key)`:** Composite per-rule key that disambiguates individual rules inside multi-rule files (such as YARA `.yar` packs, Wazuh `.xml` rulesets, and Markdown KQL collections).
- **Live rules and operational tiers:** Live counts include `alerting` (`stable`, `experimental`, `unspecified`), `hunting`, and `building-block` queries, excluding deprecated, unsupported, test, placeholder, shared macro, and non-query documentation files (see the [Report Glossary](https://rulecheck.io/state-of-detection-engineering-2026#glossary)).

---

## Quick Start

### 1. Verify All 116 Report Numbers (Python + DuckDB)

Every statistic cited in the report maps to a row in [`numbers.csv`](numbers.csv) with an executable SQL query over [`tables/`](tables/):

```python
import csv
import glob
import os
import duckdb

db = duckdb.connect()
for path in sorted(glob.glob("tables/*.csv")):
    view = os.path.splitext(os.path.basename(path))[0]
    db.execute(f"CREATE VIEW {view} AS FROM read_csv_auto('{path}', header=true)")

with open("numbers.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

for row in rows:
    actual = db.execute(row["sql"]).fetchone()[0]
    print(f"{row['key']:36s} displayed={row['displayed']:>10s}  raw={row['raw']}  actual={actual}")
```

### 2. Ad-Hoc Exploration with DuckDB CLI

**Top 10 active repositories by 2026 substantive rule changes:**

```sql
SELECT repo, primary_language, maintainer_model, live_start, live_end,
       content_events_2026, rules_content_changed_2026
FROM read_csv_auto('tables/baseline_2026_start.csv', header=true)
WHERE active_in_2026
ORDER BY rules_content_changed_2026 DESC
LIMIT 10;
```

**Convention-adjusted static check pass rates by operational tier:**

```sql
SELECT operational_tier, vendor, scored_units, adj_passed, adj_failed,
       ROUND(adj_pass_rate * 100, 1) AS pass_pct
FROM read_csv_auto('tables/quality_by_rule_type.csv', header=true)
ORDER BY scored_units DESC;
```

**Top cited hosts across active repositories (raw citations; see [`manifests/self-domains.yaml`](manifests/self-domains.yaml) to filter self-references):**

```sql
SELECT h.host,
       COUNT(DISTINCT h.repo) AS citing_repos,
       SUM(h.rules) AS citing_rules,
       SUM(h.citations) AS citations
FROM read_csv_auto('tables/citation_hosts.csv', header=true) h
JOIN read_csv_auto('tables/baseline_2026_start.csv', header=true) b
  ON h.repo = b.repo AND b.active_in_2026
GROUP BY h.host
ORDER BY citing_rules DESC
LIMIT 15;
```

---

## Published Tables (`tables/` — 89 CSVs)

### [Chapter 1 — Public rule supply, rule types, and inactive repositories](https://rulecheck.io/state-of-detection-engineering-2026#ch1) (10 tables)

| Table | Description |
|---|---|
| [`tables/baseline_2026_start.csv`](tables/baseline_2026_start.csv) | Start/end live rule counts, substantive 2026 events, commits, and `active_in_2026` flag for all 61 tracked detection and hunting repositories. |
| [`tables/repo_cohorts.csv`](tables/repo_cohorts.csv) | Content cohort, maintainer model (`vendor`, `community`, `individual`), and owning organization for all 71 tracked repositories. |
| [`tables/repo_activity.csv`](tables/repo_activity.csv) | Repository-level start/end live counts, total vs. substantive events, distinct rules changed, commit counts, and last event timestamp. |
| [`tables/reconciliation.csv`](tables/reconciliation.csv) | Commit-history accounting check verifying `start_rules + added - removed = end_rules` (`diff = 0`) per repository. |
| [`tables/rule_type_summary.csv`](tables/rule_type_summary.csv) | Active-corpus live rules stratified by content type (`alerting`, `hunting`, `building-block`) and maturity stage (`stable`, `experimental`, `unspecified`). |
| [`tables/inventory_by_purpose.csv`](tables/inventory_by_purpose.csv) | Rule counts per repository, monthly snapshot, and operational purpose, with the `live` inclusion flag. |
| [`tables/inventory_languages.csv`](tables/inventory_languages.csv) | Live rule counts, file counts, and static-quality rule counts per repository and rule language at period close. |
| [`tables/language_flows.csv`](tables/language_flows.csv) | Net 2026 rule flow per repository and rule language (`new_rules`, `converted_in`, `converted_out`, `left_rules`, `revived`). |
| [`tables/language_trend.csv`](tables/language_trend.csv) | Monthly live rule counts per repository and rule language across all 12 snapshots. |
| [`tables/dsl_dormancy.csv`](tables/dsl_dormancy.csv) | Active vs. inactive repository counts and frozen rule shares grouped by primary rule language. |

### [Chapter 2 — How public rules change, evolve, and retire](https://rulecheck.io/state-of-detection-engineering-2026#ch2) (25 tables)

| Table | Description |
|---|---|
| [`tables/activity_monthly.csv`](tables/activity_monthly.csv) | Monthly rule events, distinct rules touched, and commits per repository, change class, and commit scale. |
| [`tables/activity_summary.csv`](tables/activity_summary.csv) | Full-window rule events, distinct rules touched, event shares, and commits per repository, change class, and commit scale. |
| [`tables/rules_by_change_class.csv`](tables/rules_by_change_class.csv) | Distinct live rules receiving each change class across all commits and excluding bulk commits (`>=20` events). |
| [`tables/rules_by_change_class_labelled.csv`](tables/rules_by_change_class_labelled.csv) | Distinct live rules per change class excluding automated maintenance sweeps. |
| [`tables/logic_cosmetic_vs_semantic.csv`](tables/logic_cosmetic_vs_semantic.csv) | Modified live query events split into semantic behavior changes vs. cosmetic-only edits (comments, whitespace, list ordering). |
| [`tables/logic_change_sensitivity.csv`](tables/logic_change_sensitivity.csv) | Sensitivity bounds isolating whitespace-only and Elastic scheduling-only modifications within raw logic events. |
| [`tables/macro_activity.csv`](tables/macro_activity.csv) | Shared macro, list, and variable inventory and 2026 edit events (tracked separately from live rules). |
| [`tables/bulk_labels.csv`](tables/bulk_labels.csv) | Purpose category, automated-vs.-deliberate flag, and detection-altering classification for bulk rule commits. |
| [`tables/bulk_label_summary.csv`](tables/bulk_label_summary.csv) | Bulk-commit counts and rule events aggregated by repository, category, and automated sweep flag. |
| [`tables/bulk_label_agreement.csv`](tables/bulk_label_agreement.csv) | Dual-model and human-verification agreement rates across bulk-commit review cohorts. |
| [`tables/change_reasons.csv`](tables/change_reasons.csv) | Main-branch commit change reason and primary driver (`threat`, `environment`, `quality`, `curation`, `unclear`) per classified commit. |
| [`tables/rule_change_reasons.csv`](tables/rule_change_reasons.csv) | Per multi-commit live rule: commit counts broken down by operational change driver. |
| [`tables/why_label_agreement.csv`](tables/why_label_agreement.csv) | Model vs. human-reviewer agreement rates for commit change-reason classification. |
| [`tables/rule_churn.csv`](tables/rule_churn.csv) | Per-repository distribution of modification frequency across touched rules (`median`, `p90`, `max`). |
| [`tables/rule_lifecycle_transitions.csv`](tables/rule_lifecycle_transitions.csv) | Experimental rule additions, promotions to higher maturity tiers, explicit deprecations, and direct file deletions in 2026. |
| [`tables/rule_age.csv`](tables/rule_age.csv) | Live rule age distributions (`median`, `p25`, `p75`, and shares older than 1, 3, and 5 years) per repository. |
| [`tables/rule_age_list.csv`](tables/rule_age_list.csv) | Per live rule: age in days and dating basis (`event`, per-rule Git blame header, or first file appearance). |
| [`tables/rule_created_check.csv`](tables/rule_created_check.csv) | Comparison of author-declared rule creation dates against Git first-appearance dates per repository. |
| [`tables/rule_lifetime.csv`](tables/rule_lifetime.csv) | Lifetime distributions (`median`, `p25`, `p75`) of retired and deleted rules per repository and ending type. |
| [`tables/rule_lifetime_list.csv`](tables/rule_lifetime_list.csv) | Per retired or deleted rule: removal commit, ending type, and lifetime in days. |
| [`tables/update_burden_commits.csv`](tables/update_burden_commits.csv) | Per-commit live rule touch counts broken down by consumer impact (`behaviour`, `triage`, `metadata`, `new_detection`, `retirement`). |
| [`tables/update_burden_largest.csv`](tables/update_burden_largest.csv) | Largest single commits per repository ranked by live rules touched and share of live inventory. |
| [`tables/update_burden_summary.csv`](tables/update_burden_summary.csv) | Summary of commit delivery sizes, `100+` rule bursts, and top-commit concentration per repository. |
| [`tables/update_burden_weekly.csv`](tables/update_burden_weekly.csv) | Weekly union of live rules touched per repository split by behavioral vs. metadata changes. |
| [`tables/release_list.csv`](tables/release_list.csv) | Published GitHub Releases, tags, timestamps, and tagged commits during the 2026 window. |

### [Chapter 3 — CVE response speed and MITRE ATT&CK coverage](https://rulecheck.io/state-of-detection-engineering-2026#ch3) (11 tables)

| Table | Description |
|---|---|
| [`tables/cve_first_association.csv`](tables/cve_first_association.csv) | First 2026 rule association per `(repo, cve)` with audited disclosure dates, CISA KEV dates, CVSS/SSVC fields, and lag in days. |
| [`tables/cve_inventory.csv`](tables/cve_inventory.csv) | Live rules referencing CVE identifiers, distinct CVEs, and CISA KEV overlap per repository and snapshot. |
| [`tables/cve_lag_summary.csv`](tables/cve_lag_summary.csv) | Disclosure, publication, and CISA KEV response-lag quantiles (`min`, `p25`, `median`, `p75`, `max`) by repository and cohort. |
| [`tables/attack_adoption.csv`](tables/attack_adoption.csv) | First adoption date and lag in days for newly introduced MITRE ATT&CK v19 and v20 Enterprise techniques per repository. |
| [`tables/attack_adoption_by_platform.csv`](tables/attack_adoption_by_platform.csv) | ATT&CK v19 and v20 technique adoption counts at 30, 90, and 180 days stratified by ATT&CK platform. |
| [`tables/attack_adoption_summary.csv`](tables/attack_adoption_summary.csv) | Summary of ATT&CK technique adoption counts, horizon shares, and median adoption lags per repository and release. |
| [`tables/attack_cleanup.csv`](tables/attack_cleanup.csv) | Deprecated and revoked ATT&CK technique/tactic references remaining per monthly snapshot after each ATT&CK release. |
| [`tables/attack_cleanup_summary.csv`](tables/attack_cleanup_summary.csv) | Outdated ATT&CK reference cleanup rates at 30/90/180 days and 50%/90% clearance times per repository. |
| [`tables/attack_reference_status.csv`](tables/attack_reference_status.csv) | ATT&CK reference validity status per repository and snapshot evaluated against the contemporary ATT&CK release. |
| [`tables/attack_release_delta.csv`](tables/attack_release_delta.csv) | Techniques added, deprecated, revoked, or renamed in ATT&CK v19 and v20 Enterprise releases. |
| [`tables/attack_tactics.csv`](tables/attack_tactics.csv) | Live rule counts and shares per ATT&CK tactic under a fixed taxonomy across monthly snapshots. |

### [Chapter 4 — Required log sources and behavioral vs. indicator rules](https://rulecheck.io/state-of-detection-engineering-2026#ch4) (8 tables)

| Table | Description |
|---|---|
| [`tables/rule_inputs.csv`](tables/rule_inputs.csv) | Declared telemetry inputs (log tables, logsources, integrations, connectors) and normalized platform families per live rule. |
| [`tables/kql_blocks.csv`](tables/kql_blocks.csv) | Code blocks extracted from Markdown KQL collections by language tag, extraction basis, and syntax classification. |
| [`tables/kql_rules.csv`](tables/kql_rules.csv) | Markdown KQL repositories summarized by query-identification basis (explicitly tagged vs. syntax-identified). |
| [`tables/kql_tables.csv`](tables/kql_tables.csv) | Primary and secondary KQL tables (`join`, `lookup`, `union`) referenced by live rules across KQL repositories. |
| [`tables/rule_observables.csv`](tables/rule_observables.csv) | Per live rule: observable class counts (hashes, IPs, domains, URLs, emails, paths, executables, registry keys) and behavioral vs. indicator classification. |
| [`tables/stale_ioc_hygiene.csv`](tables/stale_ioc_hygiene.csv) | Active-corpus live rules relying exclusively on atomic indicators (`>1 year` and `>2 years` old) with no 2026 semantic logic updates. |
| [`tables/indicator_feed_rules.csv`](tables/indicator_feed_rules.csv) | Live rules functioning as recurring indicator feeds, with update cadence and indicator turnover statistics. |
| [`tables/indicator_updates.csv`](tables/indicator_updates.csv) | Per-commit indicator-only logic modifications recording added, removed, and changed indicator tokens. |

### [Chapter 5 — Maintainer capacity, pull-request review, and CI testing](https://rulecheck.io/state-of-detection-engineering-2026#ch5) (7 tables)

| Table | Description |
|---|---|
| [`tables/contributors.csv`](tables/contributors.csv) | Human contributor counts, top-1/top-5 commit concentration, bus factor, returning vs. new contributors, and bot commits per repository. |
| [`tables/integration_latency.csv`](tables/integration_latency.csv) | Author-date to commit-date integration latency quantiles per repository. |
| [`tables/pr_list.csv`](tables/pr_list.csv) | Per rule-modifying pull request: author group (`maintainer` vs. `outside`), state, merge/review timestamps, and unreviewed-merge flag. |
| [`tables/pr_checks.csv`](tables/pr_checks.csv) | CI check execution counts, 90-day GitHub check-run expiration flags, and validation/test outcome flags per pull request. |
| [`tables/pr_summary.csv`](tables/pr_summary.csv) | Pull-request volume, 30/90/180-day merge survival rates, review latency, and unreviewed-merge shares by repository and author group. |
| [`tables/ci_check_names.csv`](tables/ci_check_names.csv) | Distinct CI check names by repository, classified check category, pull-request run counts, and failure counts. |
| [`tables/ci_workflows.csv`](tables/ci_workflows.csv) | Count of GitHub Actions workflow files detected per repository. |

### [Chapter 6 — Rule licensing and commercial usage restrictions](https://rulecheck.io/state-of-detection-engineering-2026#ch6) (5 tables)

| Table | Description |
|---|---|
| [`tables/license_catalogue.csv`](tables/license_catalogue.csv) | Reviewed licence matrix detailing commercial use, modification, redistribution, attribution, share-alike, and hosted-service terms. |
| [`tables/license_evidence.csv`](tables/license_evidence.csv) | Detected repository `LICENSE`, `README`, and `NOTICE` files and rule-level licence declarations per snapshot. |
| [`tables/license_notices.csv`](tables/license_notices.csv) | Rules explicitly named in repository `NOTICE` files carrying bundled third-party licence terms. |
| [`tables/license_repos.csv`](tables/license_repos.csv) | Repository-level licence summary, mixed-licence flags, and per-rule licence field coverage per snapshot. |
| [`tables/license_rules.csv`](tables/license_rules.csv) | Effective licence, licence family, and resolution source (`rule-field`, `rule-header`, `file`, `readme`, `none`) per repository and snapshot. |

### [Chapter 7 — Static rule quality, YARA validity, and duplicate logic](https://rulecheck.io/state-of-detection-engineering-2026#ch7) (18 tables)

| Table | Description |
|---|---|
| [`tables/quality_by_rule_type.csv`](tables/quality_by_rule_type.csv) | Raw and convention-adjusted static check pass rates across active repositories stratified by operational tier and rule format. |
| [`tables/quality_by_cohort.csv`](tables/quality_by_cohort.csv) | Period-close static check pass/fail counts comparing newly added 2026 rules against older rules. |
| [`tables/quality_status.csv`](tables/quality_status.csv) | Convention-adjusted static check status (`passed`, `failed`, `error`) per repository and monthly snapshot. |
| [`tables/quality_status_raw.csv`](tables/quality_status_raw.csv) | Unadjusted static check status per repository and monthly snapshot before setting aside repository-wide optional metadata conventions. |
| [`tables/quality_status_date_format.csv`](tables/quality_status_date_format.csv) | Static check failure shares with and without legacy pre-2023 Sigma `YYYY/MM/DD` date-format violations. |
| [`tables/quality_checks.csv`](tables/quality_checks.csv) | Prevalence of each failing RuleCheck static check per repository and monthly snapshot. |
| [`tables/quality_conventions.csv`](tables/quality_conventions.csv) | Optional metadata checks set aside as repository conventions (`>=80%` omission rate; syntax, schema, satisfiability, and duplicate IDs are never excluded). |
| [`tables/quality_failed_files.csv`](tables/quality_failed_files.csv) | Per failing live rule file/unit: failing checks, low graded checks, mean score, and counterfactual pass flags. |
| [`tables/quality_r0001_violations.csv`](tables/quality_r0001_violations.csv) | Schema validation failures (`R0001`) separating legacy Sigma date-format issues from other schema violations. |
| [`tables/quality_q0200_fields.csv`](tables/quality_q0200_fields.csv) | Undeclared field references (`Q0200`) classified into Elastic Common Schema (ECS) vs. non-ECS fields. |
| [`tables/quality_attack_version_sensitivity.csv`](tables/quality_attack_version_sensitivity.csv) | ATT&CK static check failures (`R0300`, `R0301`, `R0302`) at period close across ATT&CK v18.1, v19.2, and v20.1 on matched active repositories. |
| [`tables/quality_sentinel_segments.csv`](tables/quality_sentinel_segments.csv) | Azure Sentinel static check results segmented by Microsoft, partner, and community solution tiers. |
| [`tables/parse_errors.csv`](tables/parse_errors.csv) | In-scope files that failed to parse at period close, grouped by repository and parse error class. |
| [`tables/yara_overview.csv`](tables/yara_overview.csv) | Static check outcomes across all 14 YARA repositories with `active_in_2026` flags. |
| [`tables/yara_checks.csv`](tables/yara_checks.csv) | Failure counts and shares across active-corpus YARA detection rules by RuleCheck check ID (including syntax, satisfiability, and `Q0101` precedence warnings). |
| [`tables/corpus_duplication_by_repo.csv`](tables/corpus_duplication_by_repo.csv) | Within-repository formal logical equivalence (exact duplicates), subset overlap, and unsatisfiable rule counts per rule format and repository. |
| [`tables/corpus_duplication_cross_repo.csv`](tables/corpus_duplication_cross_repo.csv) | Cross-repository pooled logical equivalence and subset overlap within each supported rule format. |
| [`tables/opensearch_sigma_mirroring.csv`](tables/opensearch_sigma_mirroring.csv) | Downstream SigmaHQ lineage across Sigma-ecosystem repositories via native rule UUID, `related[].id`, and semantic logic hash. |

### [Chapter 8 — Cited research, vendor blogs, and practitioner feeds](https://rulecheck.io/state-of-detection-engineering-2026#ch8) (5 tables)

| Table | Description |
|---|---|
| [`tables/citation_rules.csv`](tables/citation_rules.csv) | Live rules citing at least one URL and rules storing citations in structured reference fields per repository. |
| [`tables/citation_categories.csv`](tables/citation_categories.csv) | Citation counts, distinct citing rules, and distinct URLs by destination category and repository. |
| [`tables/citation_hosts.csv`](tables/citation_hosts.csv) | Citation counts and distinct citing rules by destination host, category, and repository. |
| [`tables/citation_urls.csv`](tables/citation_urls.csv) | Per live rule: cited URL, host, category, opening-snapshot flag, and 2026 introduction timestamp (use with [`manifests/self-domains.yaml`](manifests/self-domains.yaml) and [`repositories.json`](repositories.json) to exclude self-references). |
| [`tables/citation_edges.csv`](tables/citation_edges.csv) | Cross-repository citation edges from live rules to other tracked detection and emulation repositories. |

---

## Classification Manifests (`manifests/` — 5 YAML Files)

| Manifest | Purpose |
|---|---|
| [`manifests/ci-checks.yaml`](manifests/ci-checks.yaml) | Regex rules mapping GitHub Actions workflows and status checks into `rule_test`, `validation`, `security`, `build`, `process`, or `other`. |
| [`manifests/cve-disclosure-overrides.yaml`](manifests/cve-disclosure-overrides.yaml) | Audited public disclosure dates for CVEs whose earliest vendor advisory predates structured CVE/GHSA/CIRCL timestamps. |
| [`manifests/input-families.yaml`](manifests/input-families.yaml) | Normalization rules mapping declared log tables, logsources, integrations, and connectors to platform telemetry families (`windows`, `aws`, `entra_id`, `kubernetes`, `ai_services`, etc.). |
| [`manifests/licenses.yaml`](manifests/licenses.yaml) | Reviewed licence permissions matrix and verbatim per-rule licence field aliases mapped to SPDX/catalogue identifiers. |
| [`manifests/self-domains.yaml`](manifests/self-domains.yaml) | Publisher-owned domains per repository used to separate organizational self-citations from external threat-research reach. |

---

## Data Boundaries, Licensing, and Citation

- **Redistribution and privacy boundary:** No upstream rule bodies, complete queries, commit messages/subjects, pull-request descriptions, LLM rationales, or review comments are published in `tables/` or `manifests/`. Per-rule and licence-evidence tables retain only file paths, rule identifiers, short titles or single-line header summaries (drawn from a rule's description, opening comment, or file header where no separate title field exists), cited URLs, and derived metrics. Every upstream rule remains under its publisher's original licence at the pinned commit recorded in [`repositories.json`](repositories.json).
- **Dataset licence:** All tables, manifests, and documentation in this repository are published under [Creative Commons Attribution 4.0 International (CC BY 4.0)](LICENSE).

### How to Cite

> RuleCheck, *State of Detection Engineering 2026*, December 2026. Report: [https://rulecheck.io/state-of-detection-engineering-2026](https://rulecheck.io/state-of-detection-engineering-2026) · Dataset: [https://github.com/rulecheck/sode-2026](https://github.com/rulecheck/sode-2026)

```bibtex
@techreport{rulecheck_sode_2026,
  author      = {{RuleCheck}},
  title       = {State of Detection Engineering 2026},
  institution = {RuleCheck},
  year        = {2026},
  month       = dec,
  url         = {https://rulecheck.io/state-of-detection-engineering-2026},
  note        = {Companion open dataset v1.0.0: https://github.com/rulecheck/sode-2026 (CC BY 4.0)}
}
```
