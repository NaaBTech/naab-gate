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
| NG-001 | high/high | malformed-request | 2 | 0 | 0.25 |
| NG-002 | high/medium | path-traversal | 3 | 0 | 2.53 |
| NG-003 | high/high | sql-injection | 8 | 0 | 4.56 |
| NG-004 | high/high | sql-injection | 4 | 0 | 5.17 |
| NG-005 | high/high | sql-injection | 2 | 0 | 6.53 |
| NG-006 | high/medium | sql-injection | 6 | 0 | 19.49 |
| NG-007 | high/high | xss | 2 | 0 | 0.44 |
| NG-008 | medium/medium | xss | 3 | 0 | 5.99 |
| NG-009 | high/medium | xss | 2 | 0 | 0.48 |
| NG-010 | high/high | code-injection | 2 | 0 | 3.15 |
| NG-011 | high/medium | code-injection | 2 | 0 | 4.29 |
| NG-012 | high/medium | file-inclusion | 4 | 0 | 3.96 |
| NG-013 | high/high | file-disclosure | 5 | 0 | 23.21 |
| NG-014 | medium/medium | encoding-anomaly | 2 | 0 | 0.27 |
| NG-015 | medium/medium | malformed-request | 1 | 0 | 0.19 |
| NG-016 | high/high | path-traversal | 6 | 0 | 3.38 |
| NG-017 | medium/medium | malformed-request | 2 | 0 | 0.57 |
| NG-018 | critical/high | sensitive-file | 5 | 0 | 0.4 |
| NG-019 | high/high | sensitive-file | 3 | 0 | 0.58 |
| NG-020 | high/high | sensitive-file | 2 | 0 | 0.29 |
| NG-021 | high/medium | sensitive-file | 5 | 0 | 0.82 |
| NG-022 | high/medium | sensitive-file | 4 | 0 | 1.38 |
| NG-023 | medium/high | information-disclosure | 2 | 0 | 0.28 |
| NG-024 | medium/medium | malformed-request | 0 | 0 | 0.16 |
| NG-025 | medium/medium | header-inspection | 1 | 0 | 0.17 |
| NG-026 | medium/high | method-restriction | 1 | 0 | 0.16 |
| NG-027 | high/medium | injection-signature | 3 | 0 | 2.89 |
| NG-028 | high/high | sensitive-file | 2 | 0 | 0.53 |
| NG-029 | medium/medium | malformed-request | 1 | 0 | 0.64 |
| NG-030 | high/medium | command-injection | 6 | 0 | 5.67 |

> Per-rule TP/FP are non-exclusive attributions (one case can credit several rules) and do not sum to the aggregate. Independent Python re evaluation over finite synthetic corpora. Server-specific normalization (Apache/Nginx) is tested separately in tests/integration/. Do not generalize these numbers to unseen production traffic.
