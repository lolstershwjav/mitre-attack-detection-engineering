# ATT&CK Sentinel

[![Tests](https://github.com/lolstershwjav/mitre-attack-detection-engineering/actions/workflows/tests.yml/badge.svg)](https://github.com/lolstershwjav/mitre-attack-detection-engineering/actions/workflows/tests.yml)

**A defensive Windows detection engineering lab mapped to MITRE ATT&CK.** ATT&CK Sentinel ingests normalized Sysmon/Windows Security events, applies explainable behavioral detections, correlates related activity, and exports analyst-ready JSON findings.

![ATT&CK Sentinel detection pipeline](docs/architecture.svg)

## Why it matters

SOC analysts need more than isolated keyword matches. This project demonstrates event normalization, behavioral analytics, multi-event correlation, evidence preservation, severity/confidence assignment, ATT&CK mapping, coverage reporting, and regression testing.

## Detection coverage

| Rule | Behavior | ATT&CK | Data source |
|---|---|---|---|
| AS-001 | Office launches encoded/hidden PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Sysmon Event ID 1 |
| AS-002 | Scheduled task uses script interpreter or user-writable path | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Security Event ID 4698 / Sysmon 1 |
| AS-003 | Suspicious task creation followed by script execution | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Security 4698 + Sysmon 1 |

These are original educational analytics mapped to MITRE ATT&CK, not official MITRE detections or a claim of comprehensive ATT&CK coverage.

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
attack-sentinel data/sample_events.jsonl --output findings.json
```

No installation needed to run from source:

```bash
PYTHONPATH=src python -m attack_sentinel.cli data/sample_events.jsonl --output findings.json
```

## Demonstration

The included synthetic JSONL fixture has five events: two benign/context events and three suspicious events. The CLI produces three explainable alerts, including a correlated scheduled-task chain. See [sample findings](docs/sample-findings.json).

### Interactive report viewer

Run `python -m http.server 8000 --directory docs` from the repository root and open `http://localhost:8000/`. Filter synthetic findings by severity or search for hosts, rules and techniques. Expand individual findings to inspect their evidence. This viewer displays the bundled sample report; it does not execute detections in the browser.

## Input schema

One JSON object per line. Required fields: `timestamp` (timezone-aware ISO-8601), `host`, `event_id`, `user`, `image`, and `command_line`. Optional: `parent_image`, `process_guid`, and `event_uid`.

Raw EVTX/XML parsing is intentionally outside this version. Normalize authorized Sysmon/Windows Security telemetry into this schema first.

## Architecture

1. Validate and normalize events.
2. Group events by host and order by timestamp.
3. Evaluate deterministic behavioral rules.
4. Correlate scheduled-task creation and subsequent script execution within a configurable time window.
5. Deduplicate alerts while preserving source event IDs and evidence.
6. Export findings and observed ATT&CK coverage as JSON.

## Project structure

- `src/attack_sentinel/` — detection engine and CLI
- `tests/` — regression and validation tests
- `data/` — synthetic JSONL telemetry
- `docs/` — architecture, detection notes, example output
- `.github/workflows/` — Python CI

## Validation and limitations

- Runtime uses only the Python standard library; pytest is a development dependency.
- Tests cover detection logic, benign cases, correlation boundaries, input validation, coverage output, and deterministic behavior.
- Alerts are heuristics: encoded PowerShell and scheduled tasks can be legitimate. Analysts must validate context and change records.
- No production precision/recall, false-positive rate, or ATT&CK coverage percentage is claimed.
- Correlation is host/time-window based, not a full process graph or SIEM replacement.
- Never commit real endpoint logs, credentials, personal data, or customer telemetry.

## References

- [MITRE ATT&CK: PowerShell (T1059.001)](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK: Scheduled Task (T1053.005)](https://attack.mitre.org/techniques/T1053/005/)
- [MITRE Detection Strategy DET0455](https://attack.mitre.org/detectionstrategies/DET0455/)
- [MITRE Detection Strategy DET0441](https://attack.mitre.org/detectionstrategies/DET0441/)

## License

MIT. See [LICENSE](LICENSE).