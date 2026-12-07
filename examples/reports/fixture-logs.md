# OpsGuard logs report

UTC timestamp 2026-12-07T20:30:49.529+00:00

## Checks

- `logs.1` — **finding** — Log indicators found

## Observations

- `logs.1`

      {
        "source": "service.log",
        "levels": {
          "error": 2,
          "warn": 1,
          "critical": 1
        },
        "signatures": {
          "connection_refused": 2,
          "dns_error": 1,
          "oom": 1
        },
        "malformed_json_lines": 1,
        "encoding_replacements": 0,
        "oversized_lines": 0,
        "bytes_parsed": 262,
        "tail_limited": false,
        "rotation_or_truncation_seen": false
      }

## Findings

### logs.1 — critical — finding

Log indicators found

- Hypothesis (possible) — Log messages suggest a failure or warning in the sampled window
- Manual recovery — Compare timestamps and service context with live observations

Evidence

    {
      "source": "service.log",
      "levels": {
        "error": 2,
        "warn": 1,
        "critical": 1
      },
      "signatures": {
        "connection_refused": 2,
        "dns_error": 1,
        "oom": 1
      },
      "malformed_json_lines": 1,
      "encoding_replacements": 0,
      "oversized_lines": 0,
      "bytes_parsed": 262,
      "tail_limited": false,
      "rotation_or_truncation_seen": false
    }

## Limitations

- Log counts cover bounded tails of current files. Matches lack verified chronology and may include unrelated events. Raw lines are omitted.
