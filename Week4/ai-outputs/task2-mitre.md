# Week 4 - Task 2: MITRE ATT&CK Mapping (Prompt P8)

_Raw model output, saved unedited. Run on 2026-11-28 with prompt P8 from `../prompts/prompt-library.md`; the claim-by-claim check is in `../validation/validation-table.md`._

T1595: 1,069 SYN packets from one host to one target in a lab Nmap scan (`-sS -V -O`); 1,018 resets `nmap-scan.pcapng` (lab simulation)

T1592: 20 OS-fingerprinting probe packets with FIN+SYN+PSH+URG set (illegal flag combination), all to port 22 (5 probes, 1 original + 3 retransmissions each). Other probe types were not counted. Suricata SID 3000006 alerts on the FIN+SYN combination `lab scan`

T1046: Open ports 22 and 80 identified; `GET /nmaplowercheck?`, `/HNAP1`, `/evox/about`, `POST /sdk` probes `lab scan`

T1105: `TD.zip` (85,834 B, SHA256 `83e9f14a?`) downloaded over HTTP from 41[.]185[.]8[.]61 `Pikabot PCAP, Zeek files.log`

T1071.001: 126 TLS connections in 277 s to 207[.]246[.]99[.]159:443 (SNI `masterunis[.]net`) `Pikabot PCAP, Zeek`

T1571: 21 external hosts on ports such as 5243, 2967, 13724, 1194 `Zeek ssl.log, Suricata`

T1573: TLS with self-signed random-looking certificates and no SNI `Zeek x509.log`

T1048.003: FTP `STOR` to 93[.]89[.]225[.]40 (`226`, 883 B) `AgentTesla PCAP`

T1048.003: SMTP `DATA` x2 to 208[.]91[.]198[.]143:587, no STARTTLS, 100,267 B `VIP Recovery PCAP`
