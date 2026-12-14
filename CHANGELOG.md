# Changelog

## 1.1.0 (2026-12-14)

- Re-scored all 12 monthly snapshots plus 2 closing ATT&CK sensitivity runs using newer RuleCheck engine (three-tier check hierarchy, four canonical rule grades, native YARA metadata calibration, Sublime open namespaces, Sentinel multi-block `Q0219`, and Sigma `YYYY/MM/DD` advisory handling).
- Migrated semantic duplication/subsumption/overlap analysis to unified `S0001` inside RuleCheck CLI, lifting active modeled rules to 29,613 across all seven vendor adapters and introducing 2-gate significant detection-logic overlap filtering.
- Published 93 sanitized CSV tables (adding `quality_grades.csv` and `quality_by_archetype.csv`) and 134 SQL-verified report numbers.
- Separated higher severity from unproven alert containment. Added the cross-repository partial-overlap census by format and repository pair and a matched comparison excluding LOLDrivers.
- Retained the report's per-CVE lag definitions, using the earliest association across repositories for each CVE.

## 1.0.0 (2026-12-11)

- Initial public release accompanying the State of Detection Engineering 2026 report.
- Incorporates active-corpus quarantine (41 content-active vs. 20 no-update repositories), 2-LLM blind committee + human-verified commit labels, updated YARA AND/OR grouping validation, and formal semantic duplication analysis.
