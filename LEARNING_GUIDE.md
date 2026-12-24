# From beginner to interview-ready

## The six things to remember

- 4625 = failed logon. 4624 = successful logon.
- A source IP identifies a network origin, not necessarily a person.
- A SIEM helps collect and investigate security data.
- SPL tells Splunk how to search, group, filter and display that data.
- Repeated failures in a short time can be suspicious.
- A success following failures raises concern; it is not proof of compromise.

## Learn the searches one at a time

1. `| inputlookup windows_auth_synthetic.csv` — load the provided CSV.
2. `| where tonumber(EventCode)=4625` — keep failures only.
3. `| stats count AS failures BY Source_Network_Address` — count failures for each source.
4. `| eval _time=tonumber(event_epoch)` — create an event timestamp from the epoch column.
5. `| bin _time span=5m` — create non-overlapping five-minute buckets.
6. `| stats count AS failures BY _time Source_Network_Address Account_Name Computer` — count per bucket, source, account and computer.
7. `| where failures>=10` — only groups with ten or more failures.
8. Compare the latest successful login timestamp to the last failure timestamp within the suspicious bucket.

## Interview practice

**What did you build?** An offline SOC case study that models Windows network authentication events and demonstrates a basic brute-force candidate detection. I used a synthetic dataset and a Python reference analyser, and prepared SPL for reproducing the investigation in Splunk.

**What did you find?** Two groups crossed the example threshold; the higher-priority group had 24 failures followed by a successful logon for the same account, IP and host. That pattern requires further investigation.

**What would you do next?** Validate the account and source, check for approved activity, correlate host/network evidence, document findings and escalate based on impact and confidence.

**Why ten failures?** It is an illustrative threshold, not an industry standard. I would tune it against actual telemetry, account risk, known automation and false positives.

**Can you prove this was SMB?** No. Network logon type 3 is not exclusive to SMB. I need protocol-specific evidence.

## Before posting to LinkedIn

- [ ] Read the report and explain it without reading the answer.
- [ ] Run both Python scripts yourself and compare the outputs.
- [ ] Open the dataset and find the 24-failure case and later success.
- [ ] If using Splunk, execute the supplied searches and capture only genuine screenshots.
- [ ] Add your own reflections; do not present simulated findings as real-world evidence.

## Suggested LinkedIn draft (use after reviewing and reproducing it)

I've been working on a small SOC learning project focused on Windows authentication and brute-force detection.

Using a synthetic dataset of 126 Windows-style authentication records, the project explores how failed login events (4625) and successful login events (4624) can be correlated using a five-minute detection window.

Two candidates crossed the example threshold. The most interesting case involved 24 failed logins followed by a successful login from the same source IP, account and host. The key lesson: suspicious activity requires investigation, not assumptions.

The repository includes reproducible sample data, a Python validation script, SPL searches for future Splunk practice and an incident investigation report.

I'm continuing to build on my IT infrastructure and cybersecurity background by developing practical blue-team investigation skills.

#CyberSecurity #SOCAnalyst #Splunk #SIEM #ThreatDetection #BlueTeam #LearningInPublic
