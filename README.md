# Windows Authentication Threat Detection

**SOC portfolio project — Sujan Lamichhane**  
Synthetic dataset • Windows Security Event IDs 4624 / 4625 • Splunk SPL • MITRE ATT&CK T1110.001

> **Evidence status:** This is a simulated, offline SOC case study with a reproducible dataset and independently executed Python validation. The SPL searches are provided for a future Splunk run; no real host, Windows VM, live attack, or Splunk execution is represented by these results.

[Investigation report (PDF)](docs/SOC_Investigation_Report.pdf) · [Sample logs](data/windows_auth_synthetic.csv) · [Detection results](evidence/alert_results.csv) · [Learning guide](docs/LEARNING_GUIDE.md)

## Overview

This project investigates repeated network authentication failures on a fictional Windows file server, `FILE-LAB-01`. It asks whether a concentrated failure pattern merits escalation, and whether a successful authentication follows the failures. It demonstrates how event filtering, aggregation, time windows and correlation support SOC triage.

| Metric | Result |
|---|---:|
| Synthetic authentication records | 126 |
| Failed logons (4625) | 65 |
| Successful logons (4624) | 61 |
| Candidate alerts (≥10 failures / fixed 5-minute bucket) | 2 |
| Candidates with a later success in the same bucket | 1 |

![Offline analysis of synthetic authentication records](evidence/authentication_timeline.png)

## Findings

| UTC window (24 Dec 2026) | Account | Source IP | Failures | Success after last failure |
|---|---|---|---:|---|
| 10:10–10:15 | lab_admin | 192.168.56.50 | 24 | Yes, 10:14:10 |
| 10:20–10:25 | svc_backup | 192.168.56.60 | 12 | No |

- **Case A — High triage priority:** 24 failures from 10:11:00 to 10:13:42, followed by one success 28 seconds later for the same account, source and host. Investigate possible credential compromise; do not assume it.
- **Case B — Medium triage priority:** 12 failures and no matching success within the bucket or the supplied dataset. Consider a scheduled service or outdated credentials as well as password guessing.
- **Boundary control:** 9 failures from `test_user` are below the chosen threshold. This confirms the threshold behaviour, not real-world benignness.

The pattern is consistent with [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/). Network logon type 3 does not independently establish SMB or port 445. Confirm service context with network/firewall or SMB audit data.

## Method

1. Generate anonymised fictional records; no connections or login attempts are made.
2. Filter event 4625 and count failures per source.
3. Group network logons by source IP, account, destination host and fixed 5-minute UTC bucket.
4. Flag groups with at least 10 failures.
5. Compare the latest successful logon time with the latest failure time within each flagged group.
6. Investigate case context, record limitations, and recommend proportionate next steps.

## Reproduce (Python 3, no third-party packages)

From the repository root:

```bash
python3 scripts/generate_data.py
python3 scripts/analyze.py
```

Expected final line: `PASS: totals, alert cases, correlation and below-threshold control.`

The analyser writes the JSON summary, candidate results and failure counts to `evidence/`. It checks expected counts and the below-threshold control. The supplied chart is derived from the same synthetic CSV; it is not a Splunk screenshot.

### Optional: regenerate the chart

If Matplotlib is available in your Python environment, run `python3 scripts/plot_evidence.py` to recreate the evidence chart. The two reference-analysis scripts above use only Python's standard library.

## Run the searches in Splunk (optional practice)

1. Open your authorised Splunk environment. Set its display time zone to UTC.
2. In Settings → Lookups → Lookup table files, add `data/windows_auth_synthetic.csv` as `windows_auth_synthetic.csv` in your search app. Menu access depends on permissions.
3. In Search & Reporting, paste each query in `detections/`, starting with 01. These lookup searches use the dataset's epoch timestamps, not live index time filters.
4. Compare results with the generated evidence files. Record your actual Splunk version and screenshots after running them.
5. If a field or menu differs, check permissions and field extraction. Production searches require a real index, actual extracted field names, time range and tuning.

The reference implementation was executed successfully; these SPL queries have not been executed against a live Splunk instance.

## Repository contents

- [Investigation report (PDF)](docs/SOC_Investigation_Report.pdf) — main portfolio report.
- [Editable report (Word)](docs/SOC_Investigation_Report.docx)
- [Beginner study guide](docs/LEARNING_GUIDE.md) — commands, interview questions and publication checklist.
- [Data dictionary](data/DATA_DICTIONARY.md)
- `detections/` — five readable SPL search files.
- `scripts/` — deterministic generator and offline reference validation.
- `evidence/` — generated results, chart, and validation summary.

## Recommended response (analyst judgement)

Validate account ownership and source-device ownership, check authentication and endpoint logs around the activity, confirm whether the network service is SMB, and escalate the first case to incident response. For confirmed compromise, coordinate authorised containment (session revocation where applicable, password reset, and source isolation). Review service-account configuration for the second case before disrupting backup operations. Tune detection windows and thresholds using real baseline telemetry.

## Limitations

Synthetic evidence is deliberately small and engineered. It cannot establish production precision, recall, attacker identity or actual compromise. Fixed buckets can miss bursts spanning a boundary or successes just outside the bucket. A single source IP may represent many clients; destination host and account correlation help, but require context. Real logs may omit source IP, have clock skew or require different parsing.

## References

- Microsoft Learn: [4624 successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4625 failed logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- MITRE ATT&CK: [Brute Force (T1110)](https://attack.mitre.org/techniques/T1110/)
- Splunk documentation: [inputlookup](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/search-commands/inputlookup), [stats](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/search-commands/stats)

This repository was prepared as an AI-assisted learning project. Review and reproduce the results before presenting it as personal hands-on experience.
