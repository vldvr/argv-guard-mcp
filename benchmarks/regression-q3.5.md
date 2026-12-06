# Q3.5.5 CI Regression Benchmark (Corpus, Multi-CWE Accuracy & Speed)

**Status:** PASS

## 1. Corpus Manifest (`benchmarks/corpus.jsonl`)
- **Total MCP servers:** `105` (go: 18, python: 41, typescript: 46)
- **Manifest valid:** `True`

## 2. Multi-CWE Accuracy Gate (Python + TypeScript)

| CWE | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| `CWE-200` | `2` | `0` | `0` | `100.0%` | `100.0%` |
| `CWE-209` | `2` | `0` | `0` | `100.0%` | `100.0%` |
| `CWE-22` | `2` | `0` | `0` | `100.0%` | `100.0%` |
| `CWE-78` | `2` | `0` | `0` | `100.0%` | `100.0%` |
| `CWE-88` | `15` | `0` | `0` | `100.0%` | `100.0%` |
| `CWE-918` | `2` | `0` | `0` | `100.0%` | `100.0%` |
| **Total** | **`25`** | **`0`** | **`0`** | **`100.0%`** | **`100.0%`** |

## 3. Performance & Cache Gate (`tests/fixtures`)
- **Files analyzed:** `19` (`101` findings)
- **Cold scan:** `0.274s`
- **Warm cache scan:** `3.0ms` (**`90.5×`** speedup)
