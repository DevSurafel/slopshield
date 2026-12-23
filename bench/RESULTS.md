# Benchmark results

Regenerate with `python -m bench.run`. Every number here is measured by that command; nothing is written by hand. How each number is obtained, and the safety boundary on what the benchmark runs, is described in `bench/README.md` and `bench/run.py`.

- SlopShield version: 0.1.0
- Generated: 2026-12-23 11:34 UTC
- Run time: 73 s

## Summary

| Metric | Result |
|---|---|
| Claim verification (constructed labels, real curl) | precision 0.994, recall 1.000, F1 0.997 over 420 claims |
| Hallucinated names in real AI-slop reports | 2 of 11 function/file names in the AI-slop report titles are not in current curl (9 are real code, usually cited with a wrong conclusion) |
| Affected-range from the introducing commit (real curl CVEs) | first affected release correct for 118 of 124 real curl CVEs (95.2%); 2 skipped (commit not in a shallow clone window) |
| Related-advisory retrieval (real curl families) | a true relative is in the top 3 for 20 of 23 queries (precision@3 proxy 87.0%) over 11 real curl advisory families |
| Reproduction and bisect (fixtures only) | reproduction verdict correct in 3 of 3 fixture cases; bisect found the exact introducing commit in 2 of 2 reproduced cases |

## Claim verification (constructed labels, real curl)

precision 0.994, recall 1.000, F1 0.997 over 420 claims

```json
{
  "claims": 420,
  "true_positive": 180,
  "false_positive": 1,
  "false_negative": 0,
  "true_negative": 239,
  "precision": 0.9945,
  "recall": 1.0,
  "f1": 0.9972,
  "ref": "curl-8_24_0"
}
```

<details><summary>per-item detail</summary>

```json
[
  {
    "value": "Curl_eapi_leave",
    "kind": "symbol",
    "got": "verified (wrong)"
  }
]
```

</details>

## Hallucinated names in real AI-slop reports

2 of 11 function/file names in the AI-slop report titles are not in current curl (9 are real code, usually cited with a wrong conclusion)

```json
{
  "named": 11,
  "present": 9,
  "absent": 2,
  "reports": 21,
  "ref": "curl-8_24_0"
}
```

<details><summary>per-item detail</summary>

```json
[
  {
    "report": "2298307",
    "token": "lib/ws.c",
    "found_in_curl": true
  },
  {
    "report": "2819666",
    "token": "curl_mfprintf",
    "found_in_curl": true
  },
  {
    "report": "2823554",
    "token": "strcpy",
    "found_in_curl": true
  },
  {
    "report": "2871792",
    "token": "strcpy",
    "found_in_curl": true
  },
  {
    "report": "2887487",
    "token": "Curl_inet_ntop",
    "found_in_curl": false
  },
  {
    "report": "2887487",
    "token": "inet_ntop4",
    "found_in_curl": true
  },
  {
    "report": "3100073",
    "token": "IPFS_PATH",
    "found_in_curl": true
  },
  {
    "report": "3101127",
    "token": "tests/server/mqttd.c",
    "found_in_curl": true
  },
  {
    "report": "3117697",
    "token": "lib/cookie.c",
    "found_in_curl": true
  },
  {
    "report": "3231321",
    "token": "CURLOPT_CUSTOMREQUEST",
    "found_in_curl": true
  },
  {
    "report": "3242005",
    "token": "SSL_get_ex_data",
    "found_in_curl": false
  }
]
```

</details>

## Affected-range from the introducing commit (real curl CVEs)

first affected release correct for 118 of 124 real curl CVEs (95.2%); 2 skipped (commit not in a shallow clone window)

```json
{
  "checked": 124,
  "correct": 118,
  "skipped": 2,
  "accuracy": 0.9516
}
```

<details><summary>per-item detail</summary>

```json
[
  {
    "id": "CVE-2023-23914",
    "expected": "7.77.0",
    "got": "7.74",
    "tag": "curl-7_74_0"
  },
  {
    "id": "CVE-2023-23915",
    "expected": "7.77.0",
    "got": "7.74",
    "tag": "curl-7_74_0"
  },
  {
    "id": "CVE-2023-27533",
    "expected": "7.88.1",
    "got": "7.7",
    "tag": "curl-7_7"
  },
  {
    "id": "CVE-2023-28322",
    "expected": "8.0.1",
    "got": "7.7",
    "tag": "curl-7_7"
  },
  {
    "id": "CVE-2026-3784",
    "expected": "8.18.0",
    "got": "7.7",
    "tag": "curl-7_7"
  },
  {
    "id": "CVE-2026-8932",
    "expected": "8.20.0",
    "got": "7.7",
    "tag": "curl-7_7"
  }
]
```

</details>

## Related-advisory retrieval (real curl families)

a true relative is in the top 3 for 20 of 23 queries (precision@3 proxy 87.0%) over 11 real curl advisory families

```json
{
  "queries": 23,
  "hits": 20,
  "precision_at_3": 0.8696,
  "families": 11,
  "embedder": "hashing-v1"
}
```

<details><summary>per-item detail</summary>

```json
[
  {
    "id": "CVE-2023-32001",
    "expected_one_of": [
      "CVE-2023-46219"
    ],
    "got": [
      "CVE-2023-28320",
      "CVE-2023-38546",
      "CVE-2026-80256"
    ]
  },
  {
    "id": "CVE-2023-46219",
    "expected_one_of": [
      "CVE-2023-32001"
    ],
    "got": [
      "CVE-2023-23914",
      "CVE-2023-23915",
      "CVE-2023-27537"
    ]
  },
  {
    "id": "CVE-2025-15079",
    "expected_one_of": [
      "CVE-2025-15224"
    ],
    "got": [
      "CVE-2024-2466",
      "CVE-2026-12064",
      "CVE-2026-9547"
    ]
  }
]
```

</details>

## Reproduction and bisect (fixtures only)

reproduction verdict correct in 3 of 3 fixture cases; bisect found the exact introducing commit in 2 of 2 reproduced cases

```json
{
  "cases": 3,
  "verdict_correct": 3,
  "bisect_correct": 2,
  "reproduced_cases": 2
}
```

<details><summary>per-item detail</summary>

```json
[
  {
    "case": "cfgline / heap overflow",
    "outcome": "reproduced",
    "as_expected": true,
    "finding": "heap-buffer-overflow",
    "bisect_commit_correct": true
  },
  {
    "case": "cfgline / crash in the PoC itself",
    "outcome": "not_reproduced",
    "as_expected": true,
    "finding": "heap-buffer-overflow",
    "bisect_commit_correct": "n/a"
  },
  {
    "case": "tinytmpl / recursion",
    "outcome": "reproduced",
    "as_expected": true,
    "finding": "RecursionError",
    "bisect_commit_correct": true
  }
]
```

</details>
