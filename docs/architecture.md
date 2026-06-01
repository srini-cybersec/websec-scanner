# Architecture

WebSecScanner is a passive analyzer: it never opens a socket. Captured HTTP
traffic flows through a small, well-separated pipeline.

```mermaid
flowchart LR
    A[HAR / raw .http<br/>file or directory] --> B[Parsers]
    B -->|HTTPResponse[]| C[Scanner]
    C --> D{Analyzer pipeline}
    D --> D1[headers]
    D --> D2[csp]
    D --> D3[cookies]
    D --> D4[cors]
    D --> D5[disclosure]
    D --> D6[transport]
    D1 & D2 & D3 & D4 & D5 & D6 -->|Finding[]| E[Filter + sort]
    E --> F[Scoring engine<br/>0-100 + verdict]
    F --> G[ScanResult]
    G --> H{Reporters}
    H --> H1[console]
    H --> H2[json]
    H --> H3[csv]
    H --> H4[sarif]
    H --> H5[html]
```

## Components

| Layer        | Module                                   | Responsibility                                          |
|--------------|------------------------------------------|---------------------------------------------------------|
| Parsers      | `parsers/har.py`, `parsers/raw.py`       | Normalise input into `HTTPResponse` objects             |
| Model        | `http_message.py`, `models.py`           | Parser-agnostic data contract (`HTTPResponse`, `Finding`) |
| Analyzers    | `core/analyzers/*`                       | One analyzer per security domain, each emitting `Finding`s |
| Orchestrator | `core/scanner.py`                        | Run analyzers, apply filters, isolate failures          |
| Scoring      | `core/scoring.py`                        | Capped 0-100 risk score + 5-level verdict               |
| Reporting    | `reporting/*`                            | Render `ScanResult` to console/JSON/CSV/SARIF/HTML      |
| Config       | `config.py`                              | Precedence: CLI > env (`WEBSEC_*`) > YAML > defaults    |
| CLI          | `main.py`                                | Click commands: `scan`, `rules`, `version`              |

## Design principles

- **Passive & air-gap safe.** Zero network calls, zero telemetry. The tool is
  safe to run in CI and in restricted environments, and requires no
  authorization to point at a target (you only feed it traffic you already
  captured).
- **Analyzer isolation.** A crash in one analyzer is caught and logged; the
  scan continues. Findings are deterministic and sorted (severity desc, then
  rule id) for stable diffs.
- **Capped scoring.** Each severity level has a maximum contribution so a
  single noisy category cannot saturate the score and mask other issues.
- **Defensive parsing.** Parsers tolerate malformed/partial captures and the
  scanner caps body size before analysis (`max_body_bytes`).

## Severity model

| Severity | Weight | Cap |
|----------|--------|-----|
| CRITICAL | 40     | 100 |
| HIGH     | 20     | 70  |
| MEDIUM   | 8      | 40  |
| LOW      | 3      | 20  |
| INFO     | 0      | 0   |

The final score is `min(100, sum of capped per-severity contributions)`.

| Score   | Verdict     |
|---------|-------------|
| 80-100  | CRITICAL    |
| 55-79   | HIGH_RISK   |
| 30-54   | MODERATE    |
| 1-29    | LOW_RISK    |
| 0       | CLEAN       |
