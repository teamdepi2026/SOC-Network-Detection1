# Week 3 – Detection Logic

Files: `detection/detect.py` (Zeek-log detections), `detection/lab-rules.rules` (Suricata). All thresholds come from the data in this project.

## 1. Design principles from Weeks 1-3
1. **Do not use upload volume alone.** Normal baseline uploads reach 3.48 MB; the AgentTesla upload is 883 B and the VIP session 100 KB.
2. **Do not use regular intervals alone.** The Pikabot polling has CV 0.61, so a "low CV" rule misses it, while ordinary periodic traffic (for example 20 connections at ~0.9 s to one Microsoft host in the baseline) must not trigger.
3. **Combine behavior with context:** external destination, destination not in an allow list, non-standard port, missing SNI, clear-text protocol from a workstation.

## 2. Rules in `detect.py`
| ID | Logic | Default thresholds | Expected on the samples |
|---|---|---|---|
| B1 | High-frequency polling: one source to one external `IP:port` | ≥ 30 connections, median interval ≤ 10 s, span ≥ 60 s | Pikabot 207[.]246[.]99[.]159:443 (126 conns, median 2.12 s, CV 0.61) |
| B2 | Regular beacon | ≥ 8 connections, median ≥ 1 s, CV ≤ 0.3 | None expected in the samples; detects classic fixed-interval beacons |
| B3 | TLS on a non-standard port with no SNI to an external host | port not 443/8443, every handshake without SNI | The 21 Pikabot destinations |
| E1 | FTP `STOR/STOU/APPE` to an external server (Zeek ftp.log) | any | AgentTesla: 93[.]89[.]225[.]40 |
| E2 | SMTP session on 25/587 from a host that is not a listed mail server to an external server (Zeek smtp.log) | any | VIP Recovery: 208[.]91[.]198[.]143:587 (2 sessions) |
| E3 | Large upload (low confidence) | ≥ 1 MB out and ≥ 5x the bytes in | None expected; would flag the baseline's 3.48 MB upload unless allow-listed |

Allow lists (`--allow`, `--mail-servers`) hold known destinations and the organization's mail servers. File names in E1 output are redacted by default.

### Run
```
python3 detection/detect.py beacon --conn DEPI-Week2-final/Week2/logs/pikabot/zeek/conn.log --ssl DEPI-Week2-final/Week2/logs/pikabot/zeek/ssl.log
python3 detection/detect.py exfil --ftp DEPI-Week2-final/Week2/logs/agenttesla/zeek/ftp.log --smtp DEPI-Week2-final/Week2/logs/vip-recovery/zeek/smtp.log --conn DEPI-Week2-final/Week2/logs/vip-recovery/zeek/conn.log
```
**Expected output (matched in the real run):** the Pikabot run must show B1 for 207.246.99.159:443 and 21 B3 lines; AgentTesla must show E1; VIP Recovery must show two E2 lines (one per session, deduplicated by uid, so expect 2).

## 3. Suricata rules (`lab-rules.rules`)
| SID | Detects | Note |
|---|---|---|
| 3000001 | Possible SYN scan: 100 SYNs from one source in 10 s | Counts SYNs, not distinct ports; a host with many connections to one port can trigger it. Tune per network |
| 3000002 | Outbound FTP `STOR` to an external server | Clear text only |
| 3000003 | Outbound SMTP `DATA` on 25/587 | Does not see port 465 (TLS) |
| 3000004 | Pikabot polling JA3 `37f463bf...` | Needs JA3 enabled in suricata.yaml; JA3 values change with client updates. Measured: 126 alerts on the Pikabot PCAP, 125 to the C2 207[.]246[.]99[.]159 and 1 false positive to 20[.]189[.]173[.]18 |
| 3000005 | Same JA3 but only to 207[.]246[.]99[.]159 (high confidence) | Added to remove the false positive: 125 alerts, 0 false positives. Matches one known IP, so it is an IOC rule and misses new infrastructure |
| 3000006 | Illegal TCP flag combination SYN+FIN (`flags:SF+`), to the home network | `threshold: type limit, count 1, seconds 60, by_src`, so the 20 OS probes give 1 alert per source per minute. Catches this Nmap `-O` style probe, not other fingerprinting tools |

## 4. Test results
| Test | Result |
|---|---|
| `detect.py` on synthetic Zeek logs (polling, regular beacon, non-standard-port TLS, STOR, SMTP, large upload, allow list) | Done: every rule fired on its pattern and stayed quiet on benign cases |
| `detect.py` on the real Pikabot, AgentTesla and VIP logs (`DEPI-Week2-final/Week2/logs/...`) | Result: Pikabot gave B1 for 207.246.99.159:443 and 21 B3 lines (22 findings); AgentTesla gave E1; VIP Recovery gave E2 twice. All match the expected results |
| `detect.py` (beacon mode) on the 7 Week 1 baseline PCAPs (871 packets), Zeek run through Docker | Result: 0 findings. Exfil mode not applicable: no FTP or SMTP traffic in the baseline. Small baseline, so weak evidence |
| Suricata syntax: `sudo suricata -T -c /etc/suricata/suricata.yaml -S detection/lab-rules.rules` | Result: configuration loaded successfully with all 6 rules (Suricata 8.0.8). `sudo` is needed only because `/var/log/suricata/` is not writable by the user |
| Replay `nmap-scan.pcapng` (2,630 packets) | Result: SID 3000001 x1 and SID 3000006 x1 (1 alert for the 20 FIN+SYN probes, by design) |
| Replay Week 2 Pikabot PCAP | Result: SID 3000004 x126 (125 to 207.246.99.159, 1 to 20.189.173.18) and SID 3000005 x125 |
| Replay Week 2 AgentTesla PCAP | Result: SID 3000002 x1 |
| Replay Week 2 VIP Recovery PCAP | Result: SID 3000003 x4 (two sessions, two alerts each) |
| Replay the 7 Week 1 baseline PCAPs (871 packets) with all 6 rules | Result: 0 alerts |

Replays used `-k none` (no checksum validation, the PCAPs come from a VM) and one output folder per PCAP, because Suricata appends to an existing `fast.log`.

## 5. Limitations
- Zeek-based logic depends on conn/ssl/ftp/smtp log quality; encrypted channels are judged by metadata only.
- Thresholds are tuned on three public samples and one baseline host, so they need re-tuning on a real network.
- Rules 3000004 and 3000005 are IOC based (one JA3, one IP). They detect this sample and are evaded by a new server, a client update or a changed JA3. 3000005 only covers a single known address.
- Rule 3000001 counts SYNs, not distinct ports, so a busy client can trigger it, and a slow scan under 100 SYNs per 10 s will not. Rule 3000006 only sees illegal SYN+FIN flags.
- The baseline is small (7 PCAPs, 871 packets, one host). 0 alerts there is weak evidence about false positives on a real network.
- All PCAPs are lab or public samples, so thresholds are untested in production.
- Attackers can randomize intervals and ports, use port 443 with a valid SNI and certificate, or exfiltrate over HTTPS; none of these rules would flag that on its own.
