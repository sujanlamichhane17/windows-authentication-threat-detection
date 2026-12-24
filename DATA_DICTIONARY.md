# Synthetic data dictionary

The records are invented for a defensive learning exercise. They are not Windows EVTX exports. All hostnames, account names and private IPs are fictional in this context. The sample spans 24 December 2026, 10:00–10:30 UTC.

| Column | Meaning |
|---|---|
| RecordID | Sequential synthetic record number |
| timestamp | UTC ISO 8601 event timestamp |
| event_epoch | Equivalent Unix epoch seconds used by detections |
| EventCode | Windows-like event ID: 4624 success; 4625 failure |
| Account_Name | Fictional target account |
| Source_Network_Address | Fictional private network source IP |
| Computer | Destination computer name |
| LogonType | 3 (network logon); not proof of a particular protocol |
| Status | Simulated status (failure generic 0xC000006D, success 0x0) |
| SubStatus | Simulated failure detail (0xC000006A wrong password), success placeholder 0x0 |
| dataset | Always synthetic |

Status and SubStatus on success are normalised placeholders rather than fields claimed to be present in native Event 4624. Original XML structures differ by event and source.
