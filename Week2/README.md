# Week 2 – Protocol Analysis & Anomaly Identification

## 1. Project Overview

This week focuses on analyzing network traffic captures to identify suspicious communication patterns, protocol anomalies, and potential Indicators of Compromise (IOCs).

The analysis uses Wireshark, TShark, Zeek, and Suricata to investigate network activity and compare suspicious behavior with the Week 1 network baseline.

## 2. PCAP Samples

Three malware traffic samples were selected for analysis.

| Sample | Description | Capture Date | Source |
|---|---|---|---|
| AgentTesla | FTP-based data exfiltration | 2025-01-31 | https://www.malware-traffic-analysis.net/2025/01/31/index.html |
| VIP Recovery | SMTP-based data exfiltration | 2025-01-31 | https://www.malware-traffic-analysis.net/2025/01/31/index.html |
| TA577 / Pikabot | Pikabot infection with Cobalt Strike | 2023-12-18 | https://www.malware-traffic-analysis.net/2023/12/18/index.html |

The extracted PCAP files are stored in the pcaps/ directory. Their SHA256 hashes are recorded in pcap-hashes.txt.

## 3. Tools and Environment

- Wireshark: Packet inspection and protocol analysis.
- TShark: Command-line packet analysis.
- Zeek: Network metadata extraction and protocol logging.
- Suricata: Signature-based network threat detection.
- Emerging Threats Open Rules: Network threat detection signatures.
- Kali Linux: Isolated analysis environment.

## 4. Analysis Performed

- DNS query and response analysis.
- HTTP and TLS metadata inspection.
- FTP and SMTP traffic analysis.
- Suspicious external connection investigation.
- TLS SNI and JA3 fingerprint analysis.
- Zeek connection and protocol log analysis.
- Suricata alert investigation and classification.
- Comparison with Week 1 baseline traffic.
- Identification and documentation of relevant IOCs.

## 5. Repository Structure

The repository contains the following directories and files:

- pcaps/: Three selected malware traffic captures.
- logs/agenttesla/: Zeek logs and Suricata results.
- logs/vip-recovery/: Zeek and Suricata results.
- logs/pikabot/: Zeek and Suricata results.
- reports/: Analysis reports and IOC list.
- evidence/: Screenshots supporting the investigation.
- pcap-hashes.txt: SHA256 hashes of the PCAP files.
- README.md: Project documentation.

## 6. Deliverables

The following deliverables were prepared:

- reports/protocol-analysis.md: Detailed protocol analysis findings for all three PCAP samples.
- reports/alert-review.md: Suricata alert investigation and classification, including true positives, informational events, and alerts requiring further investigation.
- reports/iocs.csv: Selected Indicators of Compromise identified during the analysis.
- logs/: Zeek protocol logs and Suricata alert logs.
- evidence/: Screenshots supporting the investigation findings.
- pcap-hashes.txt: SHA256 hashes used to verify PCAP file integrity.

## 7. Key Findings

### AgentTesla

- Observed FTP communication with an external server.
- Identified an FTP upload using the STOR command.
- Suricata generated AgentTesla-related malware alerts.
- The FTP upload was confirmed by the server response indicating transfer completion.

### VIP Recovery

- Observed SMTP authentication and message submission.
- Two SMTP messages were accepted into the server queue.
- Suricata generated a Snake Keylogger-related SMTP exfiltration alert.
- External IP lookup activity and Telegram communication were also observed; these events were not independently treated as proof of exfiltration.

### TA577 / Pikabot

- Observed repeated TLS connections to suspicious external infrastructure.
- Identified suspicious domains through DNS queries and TLS SNI.
- Suricata generated 52 JA3-related alerts across 52 unique flows.
- The JA3 rule reported low confidence for possible Dridex activity. This was treated as a suspicious indicator requiring contextual investigation, not definitive malware attribution.
- A Spamhaus DROP-listed traffic alert was also observed.

## 8. Safety Notes and Limitations

- PCAP files were analyzed offline in an isolated Kali Linux environment.
- No malware executables were intentionally executed.
- Sensitive authentication credentials are excluded from reports.
- Original PCAP hashes are retained for integrity verification.
- Suricata alerts were reviewed in context and were not treated as automatic proof of compromise.
- Suricata events marked as allowed indicate that the traffic was not blocked by the observed rule action.
- Findings are limited to the traffic and metadata available in the supplied PCAP files.
- Observed network indicators should be validated against additional threat intelligence before being used in production blocking decisions.
