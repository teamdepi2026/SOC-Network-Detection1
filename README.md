# Network Traffic Analysis & C2/Exfiltration Detection for SOC

DEPI project: "Network Traffic Analysis & C2/Exfiltration Detection for SOC". The work is split by week. Each week folder has its own README with details.

| Week | Topic | Folder |
|---|---|---|
| 1 | Network foundations and traffic capture: protocol map, Wireshark filter cheat sheet, annotated PCAP, baseline traffic summary | [Week1](Week1/) |
| 2 | Protocol analysis and anomaly identification: Zeek and Suricata analysis of three malware captures, alert review, IOC list | [DEPI-Week2-final/Week2](DEPI-Week2-final/Week2/) |
| 3 | Recon, C2 and exfiltration detection: Suricata rules, detection logic, scan detection report, C2/exfiltration analysis, MITRE ATT&CK mapping | [Week3](Week3/) |
| 4 | AI-assisted triage and reporting: local LLM summaries of the PCAP findings, prompt library, manual validation, final SOC report | [Week4](Week4/) |

## Repository layout

Each week folder follows the same structure where it applies:

- `README.md`: overview, environment and findings for that week.
- `evidence/`: screenshots and small PCAP excerpts supporting the findings.
- `logs/`: Zeek and Suricata output (Weeks 2 and 3).
- `pcaps/`: the captures used in that week.
- `reports/`: written reports.

Week 3 also contains `detection/` with the Suricata rules (`lab-rules.rules`) and `detect.py`.

## Tools

Wireshark, TShark, Zeek, Suricata (with Emerging Threats Open rules) and Kali Linux. Exact versions are listed in the Week 2 and Week 3 READMEs.

## Safety notes

- The PCAP files are public malware-traffic captures and were analyzed offline in an isolated environment. No malware was executed.
- Original PCAPs may contain credentials in clear text. They are redacted from the reports and logs.
- Detection results are limited to the supplied captures. Findings from encrypted traffic are assessments from metadata, not confirmed attribution.
