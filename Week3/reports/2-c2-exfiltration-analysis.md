# Week 3 – C2 and Exfiltration Analysis

## 1. Scope and sources
- **Samples (from Week 2):** TA577/Pikabot (2023-12-18), AgentTesla-style FTP exfiltration (2025-01-31), VIP Recovery SMTP exfiltration (2025-01-31). Hashes are in `DEPI-Week2-final/Week2/pcap-hashes.txt`.
- **Evidence:** Wireshark filters on the three PCAPs (screenshots in `evidence/`) and the Week 2 Zeek/Suricata logs and `iocs.csv`.
- Findings below are metadata-based. Encrypted payloads and uploaded file contents were not inspected. Items marked *(from screenshot)* were read from the analyst's Wireshark screenshots and should be re-checked in the PCAP before submission.

## 2. Pikabot: command and control
**Victim:** 10[.]0[.]0[.]101 (all 288 Zeek connections originate from it).

### 2.1 Delivery
`GET /w0ks//?YO=1702920835` to 41[.]185[.]8[.]61 (Host `tsdandassociates[.]co[.]sz`) returned `application/zip`, 85,834 bytes, file name `TD.zip`, at 2023-12-18 17:33:58 UTC. SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a`; VirusTotal flags it with 33/63 vendors and a `pikabot` family label (checked 2026-11-23). This shows delivery, not execution.

### 2.2 Polling to masterunis[.]net
| Observation | Value | Evidence |
|---|---|---|
| Connections to 207[.]246[.]99[.]159:443 | **126** SYN packets | filter `ip.dst==207.246.99.159 && tcp.flags.syn==1 && tcp.flags.ack==0` (`c2-syn-126.png`); matches Zeek conn.log |
| Duration | 277 s, starting 18:58:07 UTC | Zeek conn.log |
| Interval | mean 2.21 s, median 2.12 s, CV 0.61; individual gaps 0.005-4.94 s | Zeek; `c2-intervals.png` |
| Connection style | one short TCP connection per poll, new source port each time | `c2-intervals.png` |
| Activity window | no traffic to this IP until about 5,050 s after capture start, then pulses until about 5,330 s | `c2-io-graph.png`; consistent with 18:58:07 UTC |
| SNI | 125 of 126 carry `masterunis[.]net`; the first has none | Zeek ssl.log |
| Certificate | Let's Encrypt R3, issued 2023-12-18 13:09:48 UTC | Zeek x509.log |
| JA3 | `37f463bf4616ecd445d4a1937da06e19` (the Dridex-rule JA3 `51c64c77...` matched only the first, no-SNI connection) | Suricata eve.json |
| JA3 rule split | SID 3000004 (JA3 only) alerts 126 times: 125 to 207[.]246[.]99[.]159:443 and 1 to 20[.]189[.]173[.]18:443 (false positive, a different server with the same client JA3). SID 3000005 (JA3 plus destination IP) alerts 125 times, all to the C2 | Suricata replay, `fast.log` counted by destination |

This is **high-frequency polling with jitter**, not a fixed-interval beacon (CV 0.61 is far from a regular schedule). It starts about 84 minutes after the download.

### 2.3 Non-standard-port TLS
21 external hosts were contacted on non-standard ports (for example 5243, 2967, 13724, 1194, 2223) with **no SNI**, each presenting a **self-signed certificate** (subject = issuer, 365-day validity, random-looking CN such as `cohoba[.]gold`). They account for 51 of the 52 Dridex-rule JA3 alerts. The busiest, 149[.]28[.]100[.]66:5243, shows 8 connections in bursts of 2-3, about 2 s apart, separated by gaps of 12-40 minutes (not periodic). None of these hosts, ports, SNIs or JA3 values appear in the Week 1 baseline (a weak comparison: different host and network).

### 2.4 Assessment
**Suspected C2 activity, medium confidence.** Basis: VirusTotal-flagged downloader first; high-frequency TLS polling to one host; 21 destinations on non-standard ports with no SNI and self-signed random certificates; a Spamhaus-listed address (154[.]211[.]12[.]126) among them. Cobalt Strike is mentioned in the sample's description but **not confirmed**: no Cobalt Strike or beacon signature fired.

## 3. DGA and web shell
- **DGA: not observed.** `dns.flags.rcode == 3` returns 10 packets in the Pikabot PCAP, all for one name (`wpad.sneakytree.farm`, ordinary Windows proxy discovery answered by the internal DNS server) *(from screenshot)*. The malware reaches its servers by IP address, so DNS-based DGA does not apply. The random-looking names in Week 2 come from certificate subjects, not from DNS queries. DNS in the other two PCAPs was not checked for NXDOMAIN bursts.
- **Web shell: not observed.** `http.request` in the Pikabot PCAP returns 27 requests: 3 to 41[.]185[.]8[.]61 (including the TD.zip download) and 24 SSDP `M-SEARCH` to 239[.]255[.]255[.]250, with no requests to `.php`/`.aspx` files or command-like parameters *(from screenshot)*. The victim is an HTTP client, not a web server.

## 4. Exfiltration
### 4.1 AgentTesla over FTP
Victim 10[.]1[.]31[.]101 sent `STOR` to 93[.]89[.]225[.]40:21 (frame 46 in the Wireshark view, 20:24:29 UTC) and the server answered `226 Transfer complete` (frame 56, 0.34 s later) *(from screenshot)*. The file name has the form `PW_<user>-DESKTOP-WE9H2FM_2025_01_31_20_24_25.html` (user part masked). The passive data connection (port 56246) carried **883 bytes** in 0.51 s. FTP is clear text; the content was not reviewed.

### 4.2 VIP Recovery over SMTP
Victim 10[.]1[.]31[.]101 sent `DATA` twice (frames 134 and 178 *(from screenshot)*) to 208[.]91[.]198[.]143:587 (`us2[.]smtp[.]mailhostbox[.]com`). Both were answered `250 2.0.0 Ok: queued as <id>`. Session sizes: 1,562 bytes and **100,267 bytes** (96.7 s). STARTTLS was not used, so the transfer was unencrypted. Queue acceptance is not delivery. Both PCAPs use the host name `DESKTOP-WE9H2FM` and are about a minute apart, so they appear to come from the same victim environment.

### 4.3 Volume is a poor indicator
| Flow | Bytes out |
|---|---|
| AgentTesla FTP data | 883 B |
| VIP Recovery SMTP | 1,562 B and 100,267 B |
| Week 1 baseline, normal uploads | up to 3.48 MB to one host (52[.]19[.]6[.]74) |

Both exfiltration cases are far below ordinary baseline uploads, so a volume threshold would miss them and flag normal traffic. Detection must rely on protocol and context (clear-text FTP upload or SMTP submission from a workstation to an external server). See `4-detection-logic.md`.

## 5. Limitations
- Lab/sample analysis from three public PCAPs; no live network.
- Payloads were not decrypted or opened; attribution rests on metadata and reputation.
- Baseline comparison is weak (7 short PCAPs, 871 packets, one personal Windows host, home network, captured at night). 0 alerts on it shows no false positives there, not that the rules are safe on a real network.
- The JA3 and IP rules (3000004, 3000005) are IOC based: they match this one sample and its server. A new C2 address or a client update (new JA3) would evade them. 3000005 trades coverage for precision: it removes the one known false positive but only covers 207[.]246[.]99[.]159.
- The 125/126 split was measured on one capture; JA3 sharing with other software on other networks was not tested.
- DGA and web shell were checked only where stated.
