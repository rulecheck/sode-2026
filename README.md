# State of Detection Engineering 2026: Open Dataset

The open dataset backing RuleCheck's [**State of Detection Engineering 2026**](https://rulecheck.io/state-of-detection-engineering-2026?utm_source=github&utm_medium=referral&utm_campaign=sode-2026&utm_content=dataset-readme) report: an empirical study of 41 content-active public detection and hunting repositories (61 detection and hunting repositories tracked across a 71-repository superset) over **2026-01-01 00:00 UTC (inclusive)** to **2026-12-01 00:00 UTC (exclusive)**.

Read the full report: [State of Detection Engineering 2026](https://rulecheck.io/state-of-detection-engineering-2026?utm_source=github&utm_medium=referral&utm_campaign=sode-2026&utm_content=dataset-readme)

Version 1.1.0 · Data license [CC BY 4.0](LICENSE) · Full methodology: [METHOD.md](METHOD.md)

## Reproduce Any Report Number

The [numbers ledger](numbers.csv) contains 155 report statistics. Run the verification queries against the CSV files in [tables/](tables/).

```python
import duckdb, glob, os
db = duckdb.connect()
for p in glob.glob('tables/*.csv'):
    db.execute(f"create view {os.path.basename(p)[:-4]} as from read_csv_auto('{p}', header=true)")
for key, displayed, sql in db.execute("select key, displayed, sql from read_csv_auto('numbers.csv') limit 5").fetchall():
    print(key, displayed, '->', db.execute(sql).fetchone()[0])
```

## Contents

| Path | Content |
|---|---|
| [`numbers.csv`](numbers.csv) | 155 report statistics: key, chapter, displayed value, raw value, format, source tables, and SQL |
| [`repositories.json`](repositories.json) | Tracked repository inventory with pinned commits, primary DSLs, rule counts, and 2026 activity flags |
| [`tables/`](tables/) | 94 sanitized CSV tables (zero rule bodies, commit subjects, PR bodies, or review notes) |
| [`manifests/`](manifests/) | 5 curated public classification manifests |
| [`datapackage.json`](datapackage.json) | Frictionless Data Package registry with resource descriptions |
| [`METHOD.md`](METHOD.md) | Complete methodology: active-corpus quarantine, rule types, static checks, YARA, `S0001`, and labelling |

## Published Tables

| Table | Description |
|---|---|
| [`tables/activity_monthly.csv`](tables/activity_monthly.csv) | Monthly rule events, distinct rules, and commits per repository, change class, and commit scale. |
| [`tables/activity_summary.csv`](tables/activity_summary.csv) | Whole-window rule events, distinct rules, and commits per repository, change class, and commit scale. |
| [`tables/attack_adoption.csv`](tables/attack_adoption.csv) | Adoption timing of newly introduced ATT&CK v19 and v20 Enterprise techniques per repository. |
| [`tables/attack_adoption_by_platform.csv`](tables/attack_adoption_by_platform.csv) | ATT&CK technique adoption stratified by ATT&CK platform. |
| [`tables/attack_adoption_summary.csv`](tables/attack_adoption_summary.csv) | Summary of ATT&CK technique adoption counts and horizons per repository and release. |
| [`tables/attack_cleanup.csv`](tables/attack_cleanup.csv) | Outdated ATT&CK technique and tactic references remaining per snapshot after each release. |
| [`tables/attack_cleanup_summary.csv`](tables/attack_cleanup_summary.csv) | Legacy ATT&CK cleanup rates and half-life metrics per repository and release. |
| [`tables/attack_reference_status.csv`](tables/attack_reference_status.csv) | ATT&CK technique reference validity per snapshot against the contemporary ATT&CK release. |
| [`tables/attack_release_delta.csv`](tables/attack_release_delta.csv) | Techniques added, deprecated, revoked, or renamed in each ATT&CK release. |
| [`tables/attack_tactics.csv`](tables/attack_tactics.csv) | Live rules per ATT&CK tactic under a fixed taxonomy across snapshots. |
| [`tables/baseline_2026_start.csv`](tables/baseline_2026_start.csv) | Start-of-period and end-of-period live rules, substantive content events, and active_in_2026 flag for all 61 tracked detection and hunting repositories. |
| [`tables/bulk_label_agreement.csv`](tables/bulk_label_agreement.csv) | Model vs. human-reviewed agreement rates across bulk-commit review cohorts. |
| [`tables/bulk_label_summary.csv`](tables/bulk_label_summary.csv) | Bulk-commit volume summarized by repository, category, mechanical flag, and detection-altering flag. |
| [`tables/bulk_labels.csv`](tables/bulk_labels.csv) | Purpose and mechanical-vs-deliberate classification for bulk rule commits (sanitized; no commit subjects or rationales). |
| [`tables/change_reasons.csv`](tables/change_reasons.csv) | Why main-line rule commits changed live rules: deterministic shape, bulk label, LLM, or human override (sanitized). |
| [`tables/ci_check_names.csv`](tables/ci_check_names.csv) | Distinct CI checks by repository, category, PR execution count, and failure count. |
| [`tables/ci_workflows.csv`](tables/ci_workflows.csv) | GitHub Actions workflow file counts per repository. |
| [`tables/citation_categories.csv`](tables/citation_categories.csv) | External citation counts and distinct citing rules by URL category and repository. |
| [`tables/citation_edges.csv`](tables/citation_edges.csv) | Cross-repository citation edges from live rules to other detection repositories. |
| [`tables/citation_hosts.csv`](tables/citation_hosts.csv) | External citation counts and distinct citing rules by host and repository. |
| [`tables/citation_rules.csv`](tables/citation_rules.csv) | Live rules citing external URLs and structured reference fields per repository. |
| [`tables/citation_urls.csv`](tables/citation_urls.csv) | Distinct cited URLs per live rule at window end with introduction timestamps. |
| [`tables/contributors.csv`](tables/contributors.csv) | Human contributor counts, commit concentration, and automated bot commits per repository. |
| [`tables/corpus_duplication_by_repo.csv`](tables/corpus_duplication_by_repo.csv) | Within-repository S0001 classifications by format. Each modeled unit receives at most one classification. Contained units are split into redundant, higher severity and event-level containment without a demonstrated severity increase or proven alert containment. |
| [`tables/corpus_duplication_comparison.csv`](tables/corpus_duplication_comparison.csv) | Separate and pooled S0001 classifications of the same modeled units in 10 Sigma and 22 Microsoft KQL repositories, including inactive sources. Both analyses exclude magicsword-io/LOLDrivers. |
| [`tables/corpus_duplication_cross_repo.csv`](tables/corpus_duplication_cross_repo.csv) | Pooled S0001 classifications by format, including inactive repositories. Cross-repository duplicate counts include all members of groups spanning repositories. Each containment link connects one narrower unit to one broader unit. Use corpus_overlap_cross_repo_complete for partial-overlap pairs. |
| [`tables/corpus_overlap_by_repo_pair.csv`](tables/corpus_overlap_by_repo_pair.csv) | Significant partial-overlap pairs by pair of repositories in each pooled analysis. Each unordered pair of query blocks contributes once. |
| [`tables/corpus_overlap_cross_repo_complete.csv`](tables/corpus_overlap_cross_repo_complete.csv) | Significant partial-overlap pairs within and across repositories in the pooled Sigma, Microsoft KQL and Sublime analyses. Counts include both members of each qualifying pair when counting distinct units involved. A unit can participate in more than one pair. |
| [`tables/cve_first_association.csv`](tables/cve_first_association.csv) | First in-window rule association per (repo, CVE) with disclosure clocks, CISA KEV dates, and lags. |
| [`tables/cve_inventory.csv`](tables/cve_inventory.csv) | Live rules declaring CVE identifiers per repository and snapshot. |
| [`tables/cve_lag_summary.csv`](tables/cve_lag_summary.csv) | Disclosure, publication, and CISA KEV lag distributions per repository and disclosure cohort. |
| [`tables/dsl_dormancy.csv`](tables/dsl_dormancy.csv) | Repository activity vs. dormancy rates in 2026 grouped by primary rule language. |
| [`tables/indicator_feed_rules.csv`](tables/indicator_feed_rules.csv) | Rules behaving as recurring indicator feeds. |
| [`tables/indicator_updates.csv`](tables/indicator_updates.csv) | Indicator-only logic modifications per rule and commit. |
| [`tables/integration_latency.csv`](tables/integration_latency.csv) | Author-to-commit integration latency per repository. |
| [`tables/inventory_by_purpose.csv`](tables/inventory_by_purpose.csv) | Rules per repository, snapshot, and purpose; live marks the operational tiers counted. |
| [`tables/inventory_languages.csv`](tables/inventory_languages.csv) | Live rules and rule files per repository and rule language at window end. |
| [`tables/kql_blocks.csv`](tables/kql_blocks.csv) | Code blocks inside Markdown KQL collections by language, basis, and syntax classifier reason. |
| [`tables/kql_rules.csv`](tables/kql_rules.csv) | Markdown KQL collections: query identification basis (author-tagged vs. syntax-detected). |
| [`tables/kql_tables.csv`](tables/kql_tables.csv) | Primary and secondary KQL tables (join, lookup, union) referenced in distinct live rules. |
| [`tables/language_flows.csv`](tables/language_flows.csv) | Change in live rules per repository and language over the window (added, language-changed, removed, revived). |
| [`tables/language_trend.csv`](tables/language_trend.csv) | Live rules per monthly snapshot, repository, and rule language. |
| [`tables/license_catalogue.csv`](tables/license_catalogue.csv) | Reviewed license catalog detailing commercial, redistribution, share-alike, and hosted-service terms. |
| [`tables/license_evidence.csv`](tables/license_evidence.csv) | Detected license files, README declarations, and rule-level license evidence per snapshot. |
| [`tables/license_notices.csv`](tables/license_notices.csv) | Rules named in NOTICE files carrying bundled third-party terms. |
| [`tables/license_repos.csv`](tables/license_repos.csv) | Repository-level license summary and mixed-license flags per snapshot. |
| [`tables/license_rules.csv`](tables/license_rules.csv) | Effective license and resolution provenance (rule-field, rule-header, file, readme, none) per repository and snapshot. |
| [`tables/logic_change_sensitivity.csv`](tables/logic_change_sensitivity.csv) | Whitespace-only and Elastic scheduling-only sensitivity bounds on live logic modifications. |
| [`tables/logic_cosmetic_vs_semantic.csv`](tables/logic_cosmetic_vs_semantic.csv) | Modified live query events split into semantic logic changes vs. cosmetic-only edits (whitespace, comments, list order). |
| [`tables/macro_activity.csv`](tables/macro_activity.csv) | Shared macro, variable, and list definitions at start/end and 2026 change events (reported separately from live rules). |
| [`tables/opensearch_sigma_mirroring.csv`](tables/opensearch_sigma_mirroring.csv) | Upstream SigmaHQ overlap across Sigma-ecosystem repositories via native UUID, related[].id lineage, and semantic logic hash. |
| [`tables/parse_errors.csv`](tables/parse_errors.csv) | In-scope files yielding no rule at window end, classified by parse error type. |
| [`tables/pr_checks.csv`](tables/pr_checks.csv) | CI check execution and 90-day check-run expiration flags per rule-touching pull request. |
| [`tables/pr_list.csv`](tables/pr_list.csv) | Per rule-touching pull request: author group, state, merge/review timestamps (no author identity or PR text). |
| [`tables/pr_summary.csv`](tables/pr_summary.csv) | Rule-touching pull request volume, survival outcomes at 30/90/180 days, and review latency by author group. |
| [`tables/quality_attack_version_sensitivity.csv`](tables/quality_attack_version_sensitivity.csv) | ATT&CK check failures (R0300, R0301, R0302) at window end across ATT&CK v18.1, v19.2, and v20.1 on matched active repositories. |
| [`tables/quality_by_archetype.csv`](tables/quality_by_archetype.csv) | Cross-vendor static check outcomes stratified by RuleCheck native archetype and maturity classifications (active 2026 repositories). |
| [`tables/quality_by_cohort.csv`](tables/quality_by_cohort.csv) | Window-end static check status comparing newly added 2026 files against older files. |
| [`tables/quality_by_rule_type.csv`](tables/quality_by_rule_type.csv) | Static check outcomes and ScoringVersion 4 grades stratified by operational rule tier and vendor adapter (active 2026 repositories). |
| [`tables/quality_checks.csv`](tables/quality_checks.csv) | Prevalence of each failing static check per repository and monthly snapshot. |
| [`tables/quality_conventions.csv`](tables/quality_conventions.csv) | Optional house-style metadata checks set aside as repository conventions (>=80% omission rate; never syntax, schema, or satisfiability). |
| [`tables/quality_failed_files.csv`](tables/quality_failed_files.csv) | Per failing live scored unit: failing checks, low graded checks, mean score, and counterfactual pass flags. |
| [`tables/quality_grades.csv`](tables/quality_grades.csv) | ScoringVersion 4 canonical four-grade rule counts (clean, advisory, defect, critical) and mean evaluable score per repository and snapshot. |
| [`tables/quality_q0200_fields.csv`](tables/quality_q0200_fields.csv) | Undeclared field references (Q0200) split into ECS vs. non-ECS fields. |
| [`tables/quality_r0001_violations.csv`](tables/quality_r0001_violations.csv) | Schema validation failures (R0001) grouped by field and violation tag. |
| [`tables/quality_sentinel_segments.csv`](tables/quality_sentinel_segments.csv) | Azure-Sentinel scored files by support tier (Microsoft, partner, community). |
| [`tables/quality_status.csv`](tables/quality_status.csv) | Convention-adjusted static check status per repository and monthly snapshot. |
| [`tables/quality_status_date_format.csv`](tables/quality_status_date_format.csv) | Failure share with and without pre-2023 Sigma YYYY/MM/DD date-format violations. |
| [`tables/quality_status_raw.csv`](tables/quality_status_raw.csv) | Unadjusted static check status per repository and monthly snapshot. |
| [`tables/reconciliation.csv`](tables/reconciliation.csv) | Integrity check: rules at window start + added - removed = rules at window end (diff = 0). |
| [`tables/release_list.csv`](tables/release_list.csv) | Published GitHub Releases during the observation window. |
| [`tables/repo_activity.csv`](tables/repo_activity.csv) | Per repository: live rules at start/end, total and substantive detection-content events, distinct rules changed, and last event. |
| [`tables/repo_cohorts.csv`](tables/repo_cohorts.csv) | Every tracked repository: content cohort, maintainer model, and organization. |
| [`tables/rule_age.csv`](tables/rule_age.csv) | Live rule age distributions (median, IQR, >1y, >3y, >5y) per repository. |
| [`tables/rule_age_list.csv`](tables/rule_age_list.csv) | Per live rule age in days and dating basis (event, blame_header, file). |
| [`tables/rule_change_reasons.csv`](tables/rule_change_reasons.csv) | Per multi-commit live rule: counts of commits by driver (threat, environment, quality, curation, unclear). |
| [`tables/rule_churn.csv`](tables/rule_churn.csv) | Distribution of per-rule modification frequency over the window. |
| [`tables/rule_created_check.csv`](tables/rule_created_check.csv) | Comparison of rule-declared creation dates against Git first-appearance dates. |
| [`tables/rule_inputs.csv`](tables/rule_inputs.csv) | Declared telemetry inputs (tables, logsources, integrations, connectors) and platform families per live rule. |
| [`tables/rule_lifecycle_transitions.csv`](tables/rule_lifecycle_transitions.csv) | Experimental rule additions, maturity graduations, explicit deprecations, and direct deletions in 2026. |
| [`tables/rule_lifetime.csv`](tables/rule_lifetime.csv) | Lifetime distributions of removed and retired rules per repository. |
| [`tables/rule_lifetime_list.csv`](tables/rule_lifetime_list.csv) | Per removed or retired rule lifetime in days. |
| [`tables/rule_observables.csv`](tables/rule_observables.csv) | Distinct observable class counts, readable flag, and matching basis per live rule at window end. |
| [`tables/rule_type_summary.csv`](tables/rule_type_summary.csv) | Active-corpus live rules stratified by operational tier (alerting stable, alerting experimental, alerting unspecified, hunting, building block). |
| [`tables/rules_by_change_class.csv`](tables/rules_by_change_class.csv) | Distinct live rules receiving each change class over the window (all commits and excluding bulk commits). |
| [`tables/rules_by_change_class_labelled.csv`](tables/rules_by_change_class_labelled.csv) | Distinct live rules per change class excluding mechanical bulk sweeps. |
| [`tables/stale_ioc_hygiene.csv`](tables/stale_ioc_hygiene.csv) | Active-corpus live rules relying solely on atomic indicators (>1 year and >2 years old) with zero 2026 semantic logic updates. |
| [`tables/update_burden_commits.csv`](tables/update_burden_commits.csv) | Per-commit live rule touch counts and consumer action breakdown. |
| [`tables/update_burden_largest.csv`](tables/update_burden_largest.csv) | Largest single commits by live rules touched per repository. |
| [`tables/update_burden_summary.csv`](tables/update_burden_summary.csv) | Summary of delivery size and consumer action burden per repository. |
| [`tables/update_burden_weekly.csv`](tables/update_burden_weekly.csv) | Weekly union of live rules touched per repository. |
| [`tables/why_label_agreement.csv`](tables/why_label_agreement.csv) | Model vs. human-reviewed agreement rates across change-reason review cohorts. |
| [`tables/yara_checks.csv`](tables/yara_checks.csv) | Prevalence of static check failures across active-corpus YARA detection rules. |
| [`tables/yara_overview.csv`](tables/yara_overview.csv) | Static check outcomes across all 14 YARA repositories, flagged by active_in_2026. |
