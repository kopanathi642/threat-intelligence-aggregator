# Threat Intelligence Aggregator (Non-AI)

Cybersecurity Internship project — Unified Mentor
Author: Kopanathi Kumar Bhargav

A blue-team toolkit that collects IOCs from multiple feeds, normalizes them,
correlates cross-feed indicators, scores severity, and generates deployable
blocklists plus an intelligence report. Pure Python standard library, no AI/ML.

## Links

- **Live demo:** https://kopanathi642.github.io/threat-intelligence-aggregator/
- **Project report (PDF):** [docs/TI_Aggregator_Documentation.pdf](docs/TI_Aggregator_Documentation.pdf)
- **Presentation:** [docs/TI_Aggregator_Presentation.pptx](docs/TI_Aggregator_Presentation.pptx) ([PDF](docs/TI_Aggregator_Presentation.pdf))

## Run

```bash
cd src
python3 ti_aggregator.py --feeds-dir ../feeds --out-dir ../output
```

## Project layout

```
ti_aggregator/
├── src/ti_aggregator.py      # the toolkit
├── feeds/                    # sample feeds (CSV, TXT, JSON)
├── output/                   # generated: normalized DB, correlation CSV,
│                             #   blocklists (ip/web/hash), ti_report.txt
├── docs/                     # Word documentation + PowerPoint presentation
├── screenshots/              # screenshots of the tool running
└── README.md
```

## Outputs produced

- `normalized_iocs.json` — unified IOC database with metadata
- `correlated_iocs.csv` — repeated indicators ranked by frequency
- `blocklist_ips.txt` / `blocklist_web.txt` / `blocklist_hashes.txt`
- `blocklists.json` — combined machine-readable blocklists
- `ti_report.txt` — final human-readable report

## Severity model (deterministic, non-AI)

| Frequency (distinct feeds) | Severity |
|---|---|
| 4 or more | High |
| 2–3 | Medium |
| 1 | Low |
