# Stage 4 - Correlation and Explainable Risk Engine

This document describes the scope, rules, limits, and known limitations of SecretShadow **Stage 4**.
Previous stages: [Stage 3](stage3-file-analysis.md), [IPC protocol](../api/ipc-protocol.md).

## 1. Principles

- **Explainability:** Every point in the 0-100 risk score is returned with a stable `ruleId`, English title/explanation, and limited evidence when available.
- **Indicator, not verdict:** Scores and correlation rules do not declare malware; no automatic deletion, quarantine, or intervention is performed.
- **Rule-based and deterministic:** No opaque model/scoring; the same input always produces the same score and reasons. `confidence = 1.0` represents deterministic rule evaluation only, not certainty of malicious intent.
- **Bounded resources:** Correlation is limited to the newest 200 analyses and 500 `file` events, at most 100 cases; at most 24 factors are stored per analysis.

## 2. Modules

| Crate / module | Role |
| --- | --- |
| `ss_correlation` | Pure, I/O-free correlation: path/folder grouping, time window, explainable case rules |
| `ss_risk` | Pure risk scoring: finding severity + context factors, bounded total and English rationale |
| `ss_db::risk` | Store over baseline `risk_assessments` and `correlations` tables (migration 0003) |
| `ss_service::risk_service` | Post-analysis correlation + risk assessment, IPC queries |
| `.NET` | 4 new IPC commands, DTOs, `EngineClient` methods, and WPF risk view |

### Correlation rules (`ss_correlation`)

Default time window is 300 seconds. All rules have stable IDs and English explanations:

| `ruleId` | Trigger | Case bonus |
| --- | --- | --- |
| `corr.rapid_changes` | >= 3 `file` events for the same path within the window | +8 |
| `corr.repeated_high_findings` | Same file analyzed >= 2 times with high/critical findings | +12 |
| `corr.double_ext_execution` | Extension mismatch/double extension + executable content | +10 |
| `corr.archive_to_executable` | Archive analysis followed by executable/script analysis in same folder within window | +20 |
| `corr.encoded_script_chain` | Encoded-command script indicator + another script/PE in same folder within window | +18 |
| `corr.suspicious_bundle` | >= 3 different files in same folder with score >= 25 | +10 |

Case bonus is capped at 35 points; case score is calculated as `min(100, max(analysis scores) + bonus)`. Case ID (`case_key`) is a stable digest (`case-<16 hex>`) derived from canonical path and first-seen time; reruns update the same case.

### Risk factors (`ss_risk`)

| `ruleId` | Condition | Points |
| --- | --- | --- |
| `risk.finding.<ruleId>` | Severity of each analysis finding (`low` 4, `medium` 10, `high` 22, `critical` 35); total finding points capped at 55 | 4-35 |
| `risk.extension_mismatch` | `file.extension_mismatch` | +12 |
| `risk.invalid_signature` | `invalid` / `untrusted` Authenticode | +30 |
| `risk.unsigned_executable` | PE/MSI, `not_signed` / `unverified` | +18 |
| `risk.high_entropy` | Entropy >= 7.5 bits/byte and content-bearing format | +10 |
| `risk.user_writable_executable` | Executable/script inside Downloads/Desktop/Temp/AppData/Public | +14 |
| `risk.double_extension` | Document extension + executable/script extension | +15 |
| `risk.archive_traversal` | `archive.path_traversal` | +20 |
| `risk.too_large_skipped` | `too_large` cutoff (adds no points) | 0 |
| `risk.correlation_bonus` | Bonus from matching correlation case (<=35) | <=35 |

Score-to-level mapping: `0 -> info`, `1-24 -> low`, `25-49 -> medium`, `50-74 -> high`, `75-100 -> critical`. Total is capped at 100.

## 3. Data Flow and Storage

```text
AnalysisService::analyze_path
    -> persist (files, file_observations, file_hashes, file_analysis, file_events)
    -> RiskService::assess_and_store
        -> refresh_correlation (last 200 analyses + 500 file events -> correlate -> upsert)
        -> ss_risk::assess_analysis + matching case bonus
        -> risk_assessments INSERT
```

Migration **0003** (`0003_stage4_risk.sql`) extends tables documented in Stage 1 (no conflicting new tables):

- `risk_assessments`: `analysis_id`, `factors_json`, `rationale`, `case_bonus` (existing `severity_band`, `reasons_json`, `confidence`, `model_version` fields are also populated; `model_version = 'stage4-rules-v1'`).
- `correlations`: `case_key` (unique index), `canonical_path`, `file_name`, `event_count`, `analysis_count`, `risk_bonus`, `rule_ids_json`, `findings_json`.
- Related indexes.

## 4. IPC and UI

Protocol version is 1 (backward-compatible command additions): `get_risk_summary`, `get_file_risk`, `list_risk_assessments`, `list_correlation_cases`. Details: [IPC protocol](../api/ipc-protocol.md).

The WPF shell shows average/max risk, assessment and case counts in the status card; the lower card shows the newest 15 assessments with time, file, score, level, and rationale (factor list in row tooltip/details). When connected to an older engine that does not support risk commands, only the risk section falls back to an "unsupported" message; connection and event views remain functional.

## 5. Limitations

- Temporal correlation is not proof of co-execution; it only reports observed proximity.
- Process tree, user session, network/registry/persistence correlation, and quarantine/rollback are out of scope for this stage (Stage 5+).
- Risk score is based on static analysis findings; it can be incomplete for encrypted/unextractable content (`risk.too_large_skipped` and `archive.unsupported_format` explicitly report these cutoffs).
- No server-to-client real-time push yet; new assessments appear on refresh.
