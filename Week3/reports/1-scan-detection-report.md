# Week 3 – Scan Detection Report (nmap-scan.pcapng)

## 1. Scope and sources
- **Capture:** `pcaps/nmap-scan.pcapng`, 2,630 packets, a controlled lab simulation (Nmap `-sS -sV -O` style scan).
- **Evidence:** Wireshark display filters on the capture (screenshots go in `evidence/`) and a Suricata replay of the PCAP (`logs/suricata/nmap-scan-fast.log`).
- Findings are metadata-based. No payload analysis was done.

## 2. Hosts
| Role | IP | MAC |
|---|---|---|
| Scanner | 192.168.111.1 | 00:50:56:c0:00:08 (VMware) |
| Target | 192.168.111.132 | 00:0c:29:61:8b:c9 (VMware) |

## 3. Findings

### 3.1 SYN scan
- 1,069 packets with SYN set and no ACK from 192.168.111.1 (40.6% of the capture).
- 20 of them are the OS probes in 3.2, so about 1,049 are plain SYN-scan packets (add `&& tcp.flags.fin==0` to get that number directly).
- All share source port 38152, Win=1024, Len=0, MSS=1460.
- The scan starts at 23:18:10 (Wireshark display time) with destination ports in non-sequential order (587, 993, 3306, 3389, 8080, 445, 22, 80, 139, ...) within milliseconds. Frames 104 and 114 probe ports 445 and 139 from the same source port about 1 ms apart.
- Indicator: one source, one source port, many destination ports in under one second.

Filter: `tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==192.168.111.1`

### 3.2 OS fingerprinting probes
- 20 packets with FIN+SYN+PSH+URG set (an invalid flag combination), all to port 22 of the target.
- 5 probes (source ports 53578, 53834, 54090, 54346, 54602), each 1 original packet plus 3 retransmissions, between 23:18:17 and 23:18:29.
- Win=256, WS=10, MSS=265.

Filter: `tcp.flags.fin==1 && tcp.flags.syn==1 && tcp.flags.urg==1`

### 3.3 Service enumeration
- The first SYN-ACK replies to the scan (source port 38152) came from two ports only: **22 and 80**.
- 231 SYN-ACK packets came from the target in total, including retransmissions and later connections to port 22 (service/version detection).
- HTTP probes seen in the scan: `GET /nmaplowercheck...`, `GET /HNAP1`, `GET /evox/about` and `POST /sdk`.

Filter: `tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==192.168.111.132`

### 3.4 Cross-check
Filtering on `ip.dst==192.168.111.132` with ports 139 and 445 shows SYNs from the scan (source port 38152, frames 104 and 114). Filtering on 10.0.0.10 returns 0 of 2,630 packets, so the 10.0.0.x addresses from Week 2 do not belong to this capture.

## 4. Detection

### 4.1 Suricata rule
SID 3000001 in `detection/lab-rules.rules` alerts on 100 SYNs from one source in 10 seconds (`threshold: type both, track by_src`). The scan sent about 1,069 SYNs in well under a minute, so it exceeds the threshold.

SID 3000006 (`flags:SF+`, limit 1 alert per 60 s per source) targets the 20 FIN+SYN+PSH+URG probes from 3.2. It is an illegal flag combination, so it needs no volume threshold.

### 4.2 Replay result
Replaying `nmap-scan.pcapng` through Suricata 8.0.8 with the six rules in `lab-rules.rules` produced **two alerts**: SID 3000001 (SYN scan) and SID 3000006 (SYN+FIN probe), one each. Each fired once for the whole scan, not once per packet. The saved log `logs/suricata/nmap-scan-fast.log` came from the earlier four-rule run (SID 3000001 only); re-run the replay to refresh it.

Time note: `fast.log` shows the event at 18:18 and Wireshark shows 23:18. It is the same event (same source port 38152); the difference is the timezone used for display.

### 4.3 False-positive check
The same rules (all six, including 3000005 and 3000006) replayed on all 7 Week 1 baseline PCAPs (871 packets) produced 0 alerts (`logs/suricata/baseline-fast.log` is empty by design).

### 4.4 Rule limitation
Rule 3000001 counts SYN packets, not distinct destination ports. A host making many connections to one port can also trigger it, and a slow scan below 100 SYNs per 10 s would not. Tune the threshold per network. Rule 3000006 only catches the illegal SYN+FIN combination, so other OS fingerprinting tools or probes with legal flags are not covered.

## 5. MITRE ATT&CK mapping
| Tactic | Technique | Evidence | Confidence |
|---|---|---|---|
| Reconnaissance | T1595.001 Active Scanning: Scanning IP Blocks | 1,069 SYN packets from one host to one target in the lab scan | High (simulation) |
| Discovery | T1046 Network Service Discovery | Open ports 22 and 80 found; HTTP probes listed in 3.3 | High (simulation) |

The full mapping is in `3-mitre-attack-mapping.md`.

## 6. Limitations
- The scan is a controlled lab simulation, not a real intrusion.
- Only one capture was analyzed.
- Rule 3000001 counts SYNs, not distinct ports (see 4.4).
- The baseline used for false positives is small (7 PCAPs, 871 packets, one host), so 0 alerts is weak evidence.
- Wireshark filters give packet counts; no flow-level (Zeek) analysis was done for this capture.
