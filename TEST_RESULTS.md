# Test Results — Extended Handover Build

All commands below were run from the project root.

## Runtime pipeline

| Dataset | Contracts | Invoices | Purchase orders | Amendments | Findings |
|---|---:|---:|---:|---:|---:|
| `data/test_small` | 11 | 196 | 198 | 4 | 246 |
| `data/full` | 50 | 921 | 938 | 4 | 661 |

Both runtime pipelines completed successfully after the extended checks were added.

## Ground-truth evaluation

| Dataset | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| test_small | 68 | 0 | 0 | 128 | 100.0% | 100.0% | 100.0% |
| full | 201 | 0 | 0 | 720 | 100.0% | 100.0% | 100.0% |

Evaluation is invoice-level: an invoice is predicted positive when it has at least one high- or medium-severity finding. The evaluator reads the labels separately; the runtime detection pipeline does not.

## Compile check

`python -m py_compile *.py` completed successfully.

## Important interpretation

These metrics describe performance against the supplied synthetic labeled dataset only. They are not evidence of 100% accuracy on real-world invoices. The supported contract interpretation is deliberately limited and still requires human review.
