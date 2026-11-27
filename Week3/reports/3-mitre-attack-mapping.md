# Week 3 – MITRE ATT&CK Mapping

Technique IDs follow ATT&CK Enterprise. Confidence refers to how directly the evidence supports the technique.

| Tactic | Technique | Evidence | Source | Confidence |
|---|---|---|---|---|
| Reconnaissance | T1595 Active Scanning | 1,069 SYN packets from one host to one target in a lab Nmap scan (`-sS -sV -O`); 1,018 resets | `nmap-scan.pcapng` (lab simulation) | High (simulation) |
| Reconnaissance | T1592 Gather Victim Host Information (closest match) | 20 OS-fingerprinting probe packets with FIN+SYN+PSH+URG set (illegal flag combination), all to port 22 (5 probes, 1 original + 3 retransmissions each). Other probe types were not counted. Suricata SID 3000006 alerts on the FIN+SYN combination | lab scan | Medium |
| Discovery | T1046 Network Service Discovery | Open ports 22 and 80 identified; `GET /nmaplowercheck…`, `/HNAP1`, `/evox/about`, `POST /sdk` probes | lab scan | High (simulation) |
| Command and Control | T1105 Ingress Tool Transfer | `TD.zip` (85,834 B, SHA256 `83e9f14a…`) downloaded over HTTP from 41[.]185[.]8[.]61 | Pikabot PCAP, Zeek files.log | High |
| Command and Control | T1071.001 Web Protocols | 126 TLS connections in 277 s to 207[.]246[.]99[.]159:443 (SNI `masterunis[.]net`) | Pikabot PCAP, Zeek | Medium (suspected C2) |
| Command and Control | T1571 Non-Standard Port | 21 external hosts on ports such as 5243, 2967, 13724, 1194 | Zeek ssl.log, Suricata | Medium |
| Command and Control | T1573 Encrypted Channel | TLS with self-signed random-looking certificates and no SNI | Zeek x509.log | Low-Medium |
| Exfiltration | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | FTP `STOR` to 93[.]89[.]225[.]40 (`226`, 883 B) | AgentTesla PCAP | High |
| Exfiltration | T1048.003 | SMTP `DATA` x2 to 208[.]91[.]198[.]143:587, no STARTTLS, 100,267 B | VIP Recovery PCAP | High |

## Not observed
| Technique | Result |
|---|---|
| T1568.002 Domain Generation Algorithms | 10 NXDOMAIN, all `wpad` (benign); the C2 is reached by IP address |
| T1505.003 Web Shell | No `.php`/`.aspx` requests in the Pikabot PCAP; the victim is a client |

## Notes
- The scan is a **controlled lab simulation**; in a real intrusion the same traffic would map to T1046 under Discovery.
- Execution of `TD.zip`, credential theft (suggested only by the `PW_` file name) and Cobalt Strike are **not evidenced** and are not mapped.
- Detection status: SIDs 3000001 to 3000006 were replayed on the lab PCAPs (see `4-detection-logic.md`).
- The IOC list with evidence is in `DEPI-Week2-final/Week2/reports/iocs.csv`.
