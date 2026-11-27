# Week 3 – Network Traffic Analysis and C2 / Exfiltration Detection

## 1. Project Overview

This week covers scan detection, command-and-control (C2) and exfiltration analysis, MITRE ATT&CK mapping, and detection logic for a SOC.

A lab Nmap capture is analyzed for scanning behavior. The three Week 2 malware PCAPs are re-examined for C2 and exfiltration. A Python detector for Zeek logs and six Suricata rules are written and tested on the Week 1 to Week 3 captures.

## 2. PCAP Samples

| Sample | Description | Source |
|---|---|---|
| nmap-scan.pcapng | Controlled lab Nmap scan (2,630 packets) | Week 3 lab capture |
| AgentTesla | FTP-based data exfiltration (2025-01-31) | Week 2, `DEPI-Week2-final/Week2/pcaps/` |
| VIP Recovery | SMTP-based data exfiltration (2025-01-31) | Week 2, `DEPI-Week2-final/Week2/pcaps/` |
| TA577 / Pikabot | Pikabot infection (2023-12-18) | Week 2, `DEPI-Week2-final/Week2/pcaps/` |

The Week 3 PCAP is stored in `pcaps/`. Its SHA256 hash is recorded in `pcap-hashes.txt`. Week 2 hashes are in `DEPI-Week2-final/Week2/pcap-hashes.txt`.

## 3. Tools and Environment

- Wireshark: display filters and packet inspection.
- Zeek: metadata logs for the Week 2 samples.
- Suricata 8.0.8: rule testing and PCAP replay.
- Python 3: `detect.py` detector for Zeek logs.
- Kali Linux: isolated analysis environment.

## 4. Analysis Performed

- SYN scan and OS fingerprinting analysis of the Nmap capture.
- Service enumeration review (open ports 22 and 80).
- C2 analysis of the Pikabot sample: delivery, TLS polling, non-standard-port TLS.
- DGA and web shell checks.
- Exfiltration analysis of the AgentTesla (FTP) and VIP Recovery (SMTP) samples.
- MITRE ATT&CK mapping.
- Detection logic: six Zeek-log rules and six Suricata rules.
- Replay of the rules on the Week 1, Week 2 and Week 3 PCAPs.

## 5. Repository Structure

- `pcaps/`: `nmap-scan.pcapng`.
- `pcap-hashes.txt`: SHA256 hash of the Week 3 PCAP.
- `logs/suricata/`: `nmap-scan-fast.log`, `week2-replay-fast.log`, `baseline-fast.log`. The baseline log is empty by design (0 alerts on normal traffic).
- `detection/`: `detect.py` (Zeek-log detections) and `lab-rules.rules` (Suricata rules).
- `reports/`: analysis reports (see Deliverables).
- `evidence/`: Wireshark screenshots (to be added).

## 6. Deliverables

- `reports/1-scan-detection-report.md`: Nmap scan detection.
- `reports/2-c2-exfiltration-analysis.md`: Pikabot C2 and the two exfiltration cases.
- `reports/3-mitre-attack-mapping.md`: ATT&CK mapping.
- `reports/4-detection-logic.md`: detection rules, thresholds and test status.
- `detection/detect.py` and `detection/lab-rules.rules`.

## 7. Key Findings

- Nmap scan: 1,069 SYN-without-ACK packets from 192.168.111.1 to 192.168.111.132 in 2,630 packets, 20 FIN+SYN+PSH+URG OS probes, open ports 22 and 80.
- Pikabot: suspected C2, medium confidence. 126 short TLS connections to 207.246.99.159:443 (masterunis.net) in 277 s, and 21 non-standard-port, no-SNI TLS destinations. Cobalt Strike was not confirmed.
- AgentTesla: FTP STOR to 93.89.225.40, 883 bytes, clear text.
- VIP Recovery: SMTP DATA twice to 208.91.198.143:587, 100,267 bytes in the larger session, no STARTTLS.
- DGA and web shell: not observed.
- Upload volume is a poor indicator: both exfiltration cases are far below the Week 1 baseline upload of 3.48 MB.
- Suricata replay with six rules: nmap-scan.pcapng gave 2 alerts (SID 3000001 x1, SID 3000006 x1); Pikabot 126 alerts for SID 3000004 and 125 for SID 3000005; AgentTesla 1 (SID 3000002); VIP Recovery 4 (SID 3000003, two sessions alerting twice each); the 7 Week 1 baseline PCAPs (871 packets) gave 0 alerts.
- Of the 126 SID 3000004 alerts, 125 went to the C2 207.246.99.159:443 and 1 to 20.189.173.18:443, a false positive. JA3 alone is not unique to the malware, so SID 3000005 adds the destination IP and gives 125 alerts with 0 false positives.

## 8. Safety Notes and Limitations

- PCAP files were analyzed offline in an isolated Kali Linux environment.
- No malware executables were executed.
- Findings are metadata-based. Payloads were not decrypted or opened.
- The Nmap capture is a controlled lab simulation.
- The baseline comparison is weak (one personal Windows host, home network, captured at night).
- Thresholds are tuned on three samples and one baseline and need re-tuning on a real network.
- Attackers can randomize intervals and ports or use HTTPS with a valid SNI; these rules alone would not flag that.
- Rule 3000001 counts SYNs, not distinct ports. Rule 3000006 only catches the illegal SYN+FIN flag combination.
- Rules 3000004 and 3000005 are IOC based (one JA3, one IP): they match this sample and miss new servers or client updates.
- The baseline is small (7 PCAPs, 871 packets, one host), so 0 alerts there is weak evidence.
- The saved logs in `logs/suricata/` came from the four-rule run; re-run the replays to refresh them with the six rules.
- Time note: Suricata `fast.log` shows 18:18 and Wireshark shows 23:18 for the same scan event; the difference is the display timezone.

## Reproduction

* Suricata version: 8.0.8
* Zeek version: not recorded (baseline run done by a teammate)
* Wireshark version: 4.6.7 (Windows host)

Check the rules (`sudo` is needed because `/var/log/suricata/` is not writable by a normal user):

```
sudo suricata -T -c /etc/suricata/suricata.yaml -S detection/lab-rules.rules
```

Replay a PCAP and read the alerts. Use a fresh output folder each time, because Suricata appends to an existing `fast.log`. `-k none` skips checksum checks (the PCAPs come from a VM):

```
rm -rf /tmp/out && mkdir -p /tmp/out
sudo suricata -c /etc/suricata/suricata.yaml -S detection/lab-rules.rules -r pcaps/nmap-scan.pcapng -l /tmp/out -k none
cat /tmp/out/fast.log
```

Run the Zeek-log detector on the Week 2 logs:

```
python3 detection/detect.py beacon --conn DEPI-Week2-final/Week2/logs/pikabot/zeek/conn.log \
    --ssl DEPI-Week2-final/Week2/logs/pikabot/zeek/ssl.log
python3 detection/detect.py exfil --ftp DEPI-Week2-final/Week2/logs/agenttesla/zeek/ftp.log \
    --smtp DEPI-Week2-final/Week2/logs/vip-recovery/zeek/smtp.log \
    --conn DEPI-Week2-final/Week2/logs/vip-recovery/zeek/conn.log
```
