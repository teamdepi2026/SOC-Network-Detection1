# Week 4 - P1: Per-Sample Summary

_Raw model output, saved unedited. Run on 2026-11-28 with P1 Per-sample summary from `../prompts/prompt-library.md` (temperature 0, seed 42, context 16384; see `../logs/run-log-batch2.csv`). The claim-by-claim check is in `../validation/validation-table.md`._

Three PCAP captures analyzed using Wireshark, Zeek, and Suricata show AgentTesla FTP exfiltration, VIP Recovery SMTP exfiltration, and TA577/Pikabot suspicious TLS activity.
Hosts include internal `10.1.31.101`, `10.0.0.101`, `10.0.0.10` and external IPs like `93.89.225.40`, `208.91.198.143`, `149.28.100.66`, `207.246.99.159`.
Ports observed are FTP `21`/`56246`, SMTP `587`, HTTP `80`, TLS `443`, and non-standard ports like `5243`, `2967`, `1194`.
Protocols include TCP, DNS, HTTP, FTP, SMTP, SMB, LDAP, Kerberos, and DCE/RPC with TLS encryption limiting payload visibility.
Evidence includes Suricata true positives for AgentTesla/VIP Recovery, JA3 hash matches, Spamhaus listed IPs, and high-frequency TLS polling patterns.
Confidence is confirmed for FTP/SMTP exfiltration alerts, suspected for Pikabot C2 activity due to encrypted traffic and low-confidence JA3 rules.
Cobalt Strike is not confirmed in the TA577 capture despite the sample description; only JA3 and Spamhaus alerts were observed.
TLS encryption prevented direct inspection of payloads, and Suricata ran in offline mode so no traffic was blocked.
