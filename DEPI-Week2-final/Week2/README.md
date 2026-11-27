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
- evidence/: Screenshots and a small PCAP excerpt (`pikabot-initial-http-41.185.8.61.pcap`) supporting the investigation.
- pcap-hashes.txt: SHA256 hashes of the PCAP files.
- README.md: Project documentation.

## 6. Deliverables

The following deliverables were prepared:

- reports/protocol-analysis.md: Detailed protocol analysis findings for all three PCAP samples.
- reports/alert-review.md: Suricata alert investigation and classification, including true positives, informational events, and alerts requiring further investigation.
- reports/behavioral-context.md: Context observations (IP lookups, Telegram, user-agent) that are useful for detection but are not IOCs.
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
- Observed an HTTP download of `TD.zip` (SHA256 in `iocs.csv`), 126 connections (125 TLS sessions with SNI masterunis.net) to one IP in under 5 minutes, and 21 non-standard-port destinations.
- Suricata generated 52 JA3-related alerts across 52 unique flows.
- The JA3 rule reported low confidence for possible Dridex activity. This was treated as a suspicious indicator requiring contextual investigation, not definitive malware attribution.
- A Spamhaus DROP-listed traffic alert was also observed.

## 8. Safety Notes and Limitations

- PCAP files were analyzed offline in an isolated Kali Linux environment.
- No malware executables were intentionally executed.
- Sensitive authentication credentials are excluded from reports and redacted from the Zeek/Suricata logs (the original PCAP still contains them in clear text).
- Original PCAP hashes are retained for integrity verification.
- Suricata alerts were reviewed in context and were not treated as automatic proof of compromise.
- Suricata ran in offline IDS mode on a PCAP file, so no traffic could be blocked; every alert therefore shows action `allowed`.
- Findings are limited to the traffic and metadata available in the supplied PCAP files.
- Observed network indicators should be validated against additional threat intelligence before being used in production blocking decisions.
<!-- week2-fixes -->
## Review addendum
- Cobalt Strike is mentioned in the Pikabot sample's public description; it was not independently confirmed in the traffic analyzed here.
- Pikabot delivery is confirmed by hash: `TD.zip` (SHA256 `83e9f14a...f6d9a`) is flagged by 33/63 VirusTotal vendors with a pikabot family label. C2 is assessed as suspected, medium confidence.
- Suricata ran in offline IDS mode on a PCAP file, so no traffic could be blocked; every alert therefore shows action `allowed`.
- None of the Week 2 IPs, ports, SNIs or JA3 hashes appear in the Week 1 baseline (weak indicator, different host and network).
- Not analyzed: internal SMB/Kerberos/LDAP traffic in the Pikabot capture beyond the ordinary AD pattern; payload contents of all samples.
## Reproduction
* Zeek version: 9.0.1 (`zeek --version`)
* Suricata version: 8.0.7 (`suricata -V`)
* Emerging Threats Open rules last updated: 2026-11-06 07:15 (`suricata-update`; modified time of `/var/lib/suricata/rules/suricata.rules`)
* Zeek: `zeek -r pcaps/<file>.pcap`
* Suricata: `suricata -r pcaps/<file>.pcap -l logs/<sample>/suricata`
* File hash: TCP stream of 41[.]185[.]8[.]61:80 reassembled with Python/scapy; sample not opened.
