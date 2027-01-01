# NaaB Gate — Independent Rule Quality Evaluation

- Registry version: `1.1.2`
- Malicious corpus: `v1.1.0` (80 cases)
- Benign corpus: `v1.1.0` (80 cases)
- Core rules evaluated: **30**

## Aggregate Metrics

| Metric | Value |
|---|---|
| True Positives (TP) | 80 |
| True Negatives (TN) | 80 |
| False Positives (FP) | 0 |
| False Negatives (FN) | 0 |
| Precision | 1.0 |
| Recall / Detection Coverage | 1.0 |
| False Positive Rate (FPR) | 0.0 |
| False Negative Rate (FNR) | 0.0 |

## Per-Rule Breakdown

| ID | Severity/Conf | Category | TP | FP | Avg match (us) |
|---|---|---|---|---|---|
| NG-001 | high/high | malformed-request | 2 | 0 | 0.38 |
| NG-002 | high/medium | path-traversal | 3 | 0 | 3.84 |
| NG-003 | high/high | sql-injection | 8 | 0 | 6.57 |
| NG-004 | high/high | sql-injection | 4 | 0 | 7.59 |
| NG-005 | high/high | sql-injection | 2 | 0 | 9.7 |
| NG-006 | high/medium | sql-injection | 6 | 0 | 28.14 |
| NG-007 | high/high | xss | 2 | 0 | 0.88 |
| NG-008 | medium/medium | xss | 3 | 0 | 8.41 |
| NG-009 | high/medium | xss | 2 | 0 | 0.95 |
| NG-010 | high/high | code-injection | 2 | 0 | 4.34 |
| NG-011 | high/medium | code-injection | 2 | 0 | 6.15 |
| NG-012 | high/medium | file-inclusion | 4 | 0 | 4.75 |
| NG-013 | high/high | file-disclosure | 5 | 0 | 32.63 |
| NG-014 | medium/medium | encoding-anomaly | 2 | 0 | 0.45 |
| NG-015 | medium/medium | malformed-request | 1 | 0 | 0.25 |
| NG-016 | high/high | path-traversal | 6 | 0 | 4.97 |
| NG-017 | medium/medium | malformed-request | 2 | 0 | 0.77 |
| NG-018 | critical/high | sensitive-file | 5 | 0 | 0.62 |
| NG-019 | high/high | sensitive-file | 3 | 0 | 0.82 |
| NG-020 | high/high | sensitive-file | 2 | 0 | 0.43 |
| NG-021 | high/medium | sensitive-file | 5 | 0 | 1.17 |
| NG-022 | high/medium | sensitive-file | 4 | 0 | 1.86 |
| NG-023 | medium/high | information-disclosure | 2 | 0 | 0.41 |
| NG-024 | medium/medium | malformed-request | 0 | 0 | 0.24 |
| NG-025 | medium/medium | header-inspection | 1 | 0 | 0.21 |
| NG-026 | medium/high | method-restriction | 1 | 0 | 0.2 |
| NG-027 | high/medium | injection-signature | 3 | 0 | 3.88 |
| NG-028 | high/high | sensitive-file | 2 | 0 | 0.74 |
| NG-029 | medium/medium | malformed-request | 1 | 0 | 0.9 |
| NG-030 | high/medium | command-injection | 6 | 0 | 7.29 |

## Optional limited cookie module (separate from core)

- Rules evaluated: **3** (NG-104..106, off by default)
- TP=12 TN=12 FP=0 FN=0 precision=1.0 recall=1.0 fpr=0.0

> Per-rule TP/FP are non-exclusive attributions (one case can credit several rules) and do not sum to the aggregate. Independent Python re evaluation over finite synthetic corpora. Server-specific normalization (Apache/Nginx) is tested separately in tests/integration/. Do not generalize these numbers to unseen production traffic.
