# Methodology

This document defines how every table in `tables/` and every statistic in `numbers.csv` was produced for the **State of Detection Engineering 2026** study.

## Population and Active-Corpus Quarantine

- **Observation window.** `2026-01-01 00:00 UTC` (inclusive) to `2026-12-01 00:00 UTC` (exclusive), with 12 monthly snapshots.
- **Tracked baseline vs. active corpus.** We tracked 71 public repositories (`repositories.json`), of which 61 are detection or hunting repositories (`tables/baseline_2026_start.csv`). Exactly 41 repositories saw at least one substantive detection content update in 2026 (live-rule events excluding `format`, `bookkeeping`, and `docs`); the remaining 20 repositories (46,947 frozen rules) saw zero detection updates and are quarantined in Chapter 1's dormancy baseline (`active_in_2026 = false`) so frozen archives never inflate 2026 activity, quality, or hygiene metrics.
- **Rule types and exclusions.** Live rules are stratified into alerting (stable, experimental, unspecified), hunting, and building-block tiers (`tables/rule_type_summary.csv`). Deprecated, unsupported, placeholder, test, reusable workspace functions, shared macro definitions, and non-query Markdown documents are excluded from live counts.

## Change Accounting, Canonicalization, and Commit Labelling

- **Reconciliation.** Every first-parent commit is diffed against its parent with `diff.renameLimit=10000` over regular file blobs (`100644`/`100755`), disambiguating multi-rule containers by `(repo, path, key)`. All 70 active-history repositories reconcile with `diff = 0` (`tables/reconciliation.csv`).
- **Semantic vs. cosmetic logic changes.** Canonical `SemanticLogicHash` strips comments, whitespace, and order-invariant literal lists to separate true semantic logic edits from cosmetic-only edits (`tables/logic_cosmetic_vs_semantic.csv`).
- **Shared macros.** Falco macros/lists, Wazuh variables, Fibratus macros, and Splunk search macros are tracked separately in `tables/macro_activity.csv`.
- **2-LLM blind committee and human verification.** Bulk commits (>=20 rule events, `tables/bulk_labels.csv`) and non-trivial change reasons (`tables/change_reasons.csv`) were classified using a two-model blind committee with conditional tie-breaker adjudication and human-in-the-loop CLI verification (`tables/bulk_label_agreement.csv`, `tables/why_label_agreement.csv`).
- **Rule age.** Multi-rule containers use per-rule header `git blame` (`age_basis = blame_header`) alongside first-appearance file history (`git log -z --name-status`) and in-window addition events.

## Threat, Telemetry, Contributor, and Licensing Metrics

- **CVEs and CISA KEV.** Earliest audited disclosure across CVE records, GitHub advisories, CIRCL Vulnerability-Lookup (filtered against multi-CVE CSAF sibling leakage), and `manifests/cve-disclosure-overrides.yaml`. 2026-disclosed CVEs are reported separately from pre-2026 historical backfills (`tables/cve_first_association.csv`).
- **MITRE ATT&CK v19 and v20.** Evaluated against contemporary ATT&CK releases per monthly snapshot plus matched-repository sensitivity across v18.1, v19.2, and v20.1 (`tables/quality_attack_version_sensitivity.csv`).
- **Telemetry and observables.** KQL table extraction covers primary pipelines and secondary `join`, `lookup`, and `union` operands across `.kql`, Markdown, and Sentinel YAML while excluding `let` bindings. YARA rules without SIEM log literals carry `basis = byte_or_string_pattern` (`tables/rule_observables.csv`); stale atomic-only production debt is measured in `tables/stale_ioc_hygiene.csv`.
- **Contributors, PRs, and CI.** Expanded bot filters separate automation from humans; corporate email cross-referencing prevents vendor staff from being miscounted as outside contributors; GitHub's 90-day check-run expiration is separated via `check_runs_expired` (`tables/pr_checks.csv`).
- **Licensing.** Four provenance tiers (`LICENSE` file, per-rule field/SPDX header, `README`-only declaration, none found) joined against `manifests/licenses.yaml`.

## Static Quality, YARA, and Formal Semantic Relations

- **Historical schemas.** Monthly snapshots are scored against contemporary Elastic Stack bundles (`8.19.24` through `9.6.1`) and contemporary ATT&CK versions.
- **Category-gated 80% conventions.** Only optional house-style metadata checks (`R0100`, `R0101`, `R0102`, `R0200`, `R0201`, `R0300`, `R0301`, `R0302`, `R0500`..`R0503`) failing on >=80% of a repository's live units are adjusted as conventions (`tables/quality_conventions.csv`). Syntax (`Q0001`), pattern validity (`Q0210`), satisfiability (`Q0219`), schema validation (`R0001`), and duplicate identity (`R0400`/`R0401`/`R0407`) are never masked.
- **YARA.** Scored using RuleCheck's embedded YARA-X grammar and semantic validator (`bac3ff9` AND/OR grouping fix), surfacing both hard failures and graded `Q0101` precedence warnings (`tables/yara_checks.csv`).
- **Semantic duplication and lineage.** Within-vendor equivalence, subsumption, and unsatisfiability are proved via RuleCheck (`tables/corpus_duplication_by_repo.csv`, `tables/corpus_duplication_cross_repo.csv`); downstream SigmaHQ lineage includes `native_id`, `related[].id`, and `semantic_logic_hash` (`tables/opensearch_sigma_mirroring.csv`).

## Privacy and Licence Boundary

No upstream rule bodies, complete queries, commit subjects, pull-request bodies, LLM rationales, or human review notes are published in `tables/` or `manifests/`; per-rule and licence-evidence tables retain only file paths, rule identifiers, short titles or single-line header summaries (drawn from a rule's description, opening comment, or file header where no separate title field exists), cited URLs, and derived metrics. Upstream rules remain under their respective repositories' licences.
