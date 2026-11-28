# Week 4 – Manual Validation of Model Output

Model: `qwen3.5:9b` via Ollama (local). Raw outputs: `../ai-outputs/` (model text unchanged; each file has a title and a short header added).
Checked by hand on 2026-11-28 against the Week 2 and Week 3 files in this repository.

Result values: **Correct** (matches the source), **Wrong** (the source says something else),
**Partly** (right idea, wrong or incomplete detail), **Invented** (not in any source).

Source files used for the check: `Week3/README.md`, `Week3/reports/1-scan-detection-report.md`,
`Week3/reports/2-c2-exfiltration-analysis.md`, `Week3/reports/3-mitre-attack-mapping.md`,
`Week3/reports/4-detection-logic.md`, `Week3/detection/lab-rules.rules`,
`DEPI-Week2-final/Week2/README.md`, `DEPI-Week2-final/Week2/reports/iocs.csv`.

## Summary

This section covers the first four runs. A second batch of eight runs (P1, P3, P4 re-run, P5, P6, P7, P10, P11) is checked in the "Batch 2" section at the end, with combined totals.

| Output | Prompt | Claims checked | Correct | Partly | Wrong | Invented |
|---|---|---|---|---|---|---|
| `task1-ioc-table.md` | P4 IOC extraction | 8 | 8 | 0 | 0 | 0 |
| `task2-mitre.md` | P8 MITRE mapping | 12 | 9 | 1 | 2 | 0 |
| `task3-exec-summary.md` | P2 Executive summary | 6 | 4 | 1 | 1 | 0 |
| `task4-recommendations.md` | P9 Recommendations | 8 | 4 | 2 | 2 | 0 |
| **Total** | | **34** | **25** | **4** | **5** | **0** |

No IP, domain or hash was invented. The errors are transcription slips, one wrong inference about a date, one characterisation that over-generalised "lab simulation" to the malware captures, one repeated figure ("1,018 resets") that no source supports, and one misstatement of what a Suricata rule matches (claim 28).

## Reference values (copied from the sources, not changed)

| Item | True value | Source |
|---|---|---|
| Nmap SYN-without-ACK packets | 1,069 of 2,630 packets, 192.168.111.1 to 192.168.111.132 | Week3 README; `1-scan-detection-report.md` 3.1 |
| Nmap scan style | `-sS -sV -O` style scan | `1-scan-detection-report.md` 1 |
| Nmap OS probes | 20 packets, FIN+SYN+PSH+URG, all to port 22, 5 source ports with 1 original + 3 retransmissions each | `1-scan-detection-report.md` 3.2 |
| Open ports | 22 and 80 | `1-scan-detection-report.md` 3.3 |
| Pikabot polling | 126 connections to 207.246.99.159:443 in 277 s; 125 with SNI `masterunis.net` | Week3 report 2, 2.2 |
| Pikabot non-standard-port destinations | 21 external hosts, no SNI, self-signed certs | Week3 report 2, 2.3 |
| Pikabot JA3 alerts (SID 2028765) | 52 alerts, 52 flows, 22 destination IPs | `iocs.csv` (JA3 row); Week2 README |
| TD.zip | 85,834 bytes; SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a` | `iocs.csv` |
| AgentTesla upload | FTP `STOR` to 93.89.225.40:21, `226 Transfer complete`, 883 B, clear text | Week3 report 2, 4.1 |
| VIP Recovery upload | SMTP `DATA` twice to 208.91.198.143:587, sessions of 1,562 B and 100,267 B, no STARTTLS | Week3 report 2, 4.2 |
| Suricata rules | SID 3000001 counts SYNs (not ports); SID 3000006 is `flags:SF+` (SYN+FIN) | `lab-rules.rules`; `4-detection-logic.md` 3 |
| Baseline alerts, six rules | 0 on 7 PCAPs (871 packets) | Week3 README |
| VirusTotal check date | 2026-11-23 (five days before this validation) | `iocs.csv` |
| Cobalt Strike | not confirmed | Week2 README addendum; Week3 report 2 |

## Claim check

### task1-ioc-table.md (P4)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 1 | `Domain ftp[.]gizemetiket[.]com[.]tr`, AgentTesla, high: `zeek dns.log: A record -> 93[.]89[.]225[.]40; ftp.log uid C8kUoA30MnfOLJh6hf` | Same value, sample, confidence and evidence | `iocs.csv` | Correct | |
| 2 | `IP 93[.]89[.]225[.]40`, AgentTesla, high: `STOR at 20:24:29 UTC, reply 226 Transfer complete; ftp-data port 56246 883 bytes; Suricata SIDs 2063399, 2029927` | Same | `iocs.csv` | Correct | |
| 3 | `Domain masterunis[.]net`, Pikabot, medium: `zeek ssl.log 125 SNI hits; conn.log 126 conns in 277 s` | Same | `iocs.csv` | Correct | |
| 4 | `IP 207[.]246[.]99[.]159`, Pikabot, medium: `zeek conn.log 126 conns to :443; one flow in SID 2028765 alerts` | Same | `iocs.csv` | Correct | |
| 5 | `Domain shakyastatuestrade[.]com`, Pikabot, low: `zeek x509.log` | Same | `iocs.csv` | Correct | |
| 6 | `IP 143[.]95[.]249[.]177`, Pikabot, low: `zeek dns.log (shakyastatuestrade[.]com) and ssl.log; about 1.6 MB received in one TLS session` | Same | `iocs.csv` | Correct | |
| 7 | `Domain tsdandassociates[.]co[.]sz`, Pikabot, high: `GET /w0ks/?92444881 200 then /w0ks//?YO=1702920835 200 (85834 bytes zip)` | Same | `iocs.csv` | Correct | |
| 8 | `IP 41[.]185[.]8[.]61`, Pikabot, high: same `http.log uid C4zegUyE0EwfKmGSe` | Same | `iocs.csv` | Correct | |

Every value, sample label and confidence level matches the CSV. The output returned 8 of the 41 IOC
rows (no JA3, file, URL, SHA256, SMTP or user-agent rows), so the extraction is faithful but not
complete; see Coverage gaps below.

### task2-mitre.md (P8)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 9 | `T1595: 1,069 SYN packets from one host to one target` | 1,069 SYN-without-ACK packets, one source to one target | `1-scan-detection-report.md` 3.1 | Correct | |
| 10 | `in a lab Nmap scan (-sS -V -O)` | `-sS -sV -O` style scan | `1-scan-detection-report.md` 1 | **Wrong** | `-V` is not Nmap's version-detection flag; the source says `-sV`. |
| 11 | `1,018 resets` (printed after the T1595 line) | The figure is in the Week 3 MITRE table, but no filter, log or report in the repo supports it | `3-mitre-attack-mapping.md` | **Wrong** | The model repeated a figure that cannot be re-derived from anything committed. It is left out of the final report. The first version of this table wrongly said the model omitted it. |
| 12 | `T1592: 20 OS-fingerprinting probe packets with FIN+SYN+PSH+URG set ... all to port 22 (5 probes, 1 original + 3 retransmissions each)` | 20 packets, 5 source ports, 1 original + 3 retransmissions each, all to port 22 | `1-scan-detection-report.md` 3.2 | Correct | The arithmetic (5 x 4 = 20) holds. |
| 13 | `Suricata SID 3000006 alerts on the FIN+SYN combination` | `flags:SF+`, limit 1 per 60 s per source | `lab-rules.rules` | Correct | |
| 14 | `T1046: Open ports 22 and 80 identified; GET /nmaplowercheck?, /HNAP1, /evox/about, POST /sdk probes` | Same four probes, ports 22 and 80 | `1-scan-detection-report.md` 3.3 | Correct | |
| 15 | `T1105: TD.zip (85,834 B, SHA256 83e9f14a?) downloaded over HTTP from 41[.]185[.]8[.]61` | 85,834 B, SHA256 `83e9f14a...f6d9a`, from 41.185.8.61 | `iocs.csv` | Correct | Hash truncated with `?`, not altered. |
| 16 | `T1071.001: 126 TLS connections in 277 s to 207[.]246[.]99[.]159:443 (SNI masterunis[.]net)` | 126 connections in 277 s, 125 with that SNI | Week3 report 2, 2.2 | Correct | |
| 17 | `T1571: 21 external hosts on ports such as 5243, 2967, 13724, 1194` | 21 external hosts on non-standard ports | Week3 report 2, 2.3 | Correct | |
| 18 | `T1573: TLS with self-signed random-looking certificates and no SNI` | Self-signed, random-looking CN, no SNI | Week3 report 2, 2.3 | Correct | |
| 19 | `T1048.003: FTP STOR to 93[.]89[.]225[.]40 (226, 883 B)` | STOR, `226 Transfer complete`, 883 B | Week3 report 2, 4.1 | Correct | |
| 20 | `T1048.003: SMTP DATA x2 to 208[.]91[.]198[.]143:587, no STARTTLS, 100,267 B` | Two sessions: 1,562 B and 100,267 B | Week3 report 2, 4.2 | **Partly** | One byte figure for two sessions. 100,267 B is the larger session only. |

### task3-exec-summary.md (P2)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 21 | `Week 3 found a controlled lab scan simulating network reconnaissance, including OS fingerprinting probes detected by custom Suricata rules` | Lab Nmap scan; SID 3000001 x1 and SID 3000006 x1 on replay | `1-scan-detection-report.md` 4.2 | Correct | |
| 22 | `Week 2 analysis confirmed high-confidence data exfiltration via FTP and SMTP protocols from AgentTesla and VIP Recovery` | Both IOCs marked high; FTP STOR and SMTP DATA exfiltration | `iocs.csv`; Week3 report 2, 4 | Correct | |
| 23 | `The primary recommendation is to block the specific external IPs and domains listed in the IOC list` | Sources ask for reputation checks before blocking (delivery hosts may be compromised legitimate sites) and prefer detection by protocol and context | Week2 README 8; Week3 report 2, 2.4 | **Partly** | Blocking is valid, but "block the listed IPs and domains" is stronger than the sources. |
| 24 | `Do not treat any findings as a confirmed breach because the active traffic represents lab simulations rather than verified intrusions` | Only the Nmap capture is a lab simulation; the other three are public malware traffic captures analysed offline | Week2 README 2; Week3 README 8 | **Wrong** | The conclusion (not a confirmed breach) is right; the reason is wrong and misrepresents the malware captures. |
| 25 | `Verify the reputation of delivery hosts like tsdandassociates[.]co[.]sz before blocking, as they may be compromised legitimate sites` | Same wording in the IOC notes | `iocs.csv` | Correct | |
| 26 | `Use custom Suricata rules and context-aware detection to find malicious activity beyond simple volume thresholds` | Upload volume is a poor indicator; detection by protocol and context | Week3 report 2, 4.3; `4-detection-logic.md` 1 | Correct | |

### task4-recommendations.md (P9)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 27 | `Tune Suricata SID 3000001 to track distinct destination ports instead of counting total SYN packets` | Rule counts SYNs, not distinct ports; a host with many connections to one port can trigger it | `lab-rules.rules`; `4-detection-logic.md` 4.4 | Correct | This is the documented limitation of the rule. |
| 28 | `SID 3000006 only catches FIN+SYN+PSH+URG` | Rule matches `flags:SF+`, i.e. any SYN+FIN packet | `lab-rules.rules`; `4-detection-logic.md` 3 | **Wrong** | The rule matches any SYN+FIN packet, not only the four-flag probe, so "only" misstates the rule. The advice to cover other probe types is still right, but the claim itself is false. Rated Wrong after review. |
| 29 | `Block IP 208[.]91[.]198[.]143 immediately ... but verify the ownership of domain us2[.]smtp[.]mailhostbox[.]com before blocking it globally` | The IP is a commercial mail host (`mailhostbox`) abused as an exfiltration channel; sources say verify before blocking | `iocs.csv`; Week3 report 2, 4.2 | **Partly** | Blocking a shared mail provider's IP can cut legitimate mail; the source's caution applies to the host, not only the domain. |
| 30 | `Block IP 93[.]89[.]225[.]40 and SHA256 83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a ... may break legitimate access if it is not fully associated with the threat` | IP and full hash match; the FTP domain is a high-confidence IOC | `iocs.csv` | Correct | The hedge on the domain is weaker than the evidence, which rates it high confidence. |
| 31 | `Monitor TLS ... for self-signed certificates with no SNI and random-looking CN on non-standard ports ... even though they do not match a specific JA3 hash` | Those 21 destinations matched JA3 `51c64c77...` (51 of the 52 Dridex-rule alerts) | Week3 report 2, 2.3; `iocs.csv` | **Partly** | The monitoring advice is right; the claim that they match no JA3 is wrong. They matched a low-confidence JA3, just not the polling one. |
| 32 | `logs/suricata/nmap-scan-fast.log came from an earlier four-rule run and the current log should be refreshed` | The saved log came from the four-rule run; re-run to refresh | `1-scan-detection-report.md` 4.2; Week3 README 8 | Correct | A real limitation, correctly reported as a doubt. |
| 33 | `VirusTotal was checked on 2026-11-23; this date is in the future` | 2026-11-23 is five days before this validation | `iocs.csv` | **Wrong** | The model had no clock. It invented a reason to distrust a valid date. |
| 34 | `DEPI-Week2-final/Week2/reports/iocs.csv ... without confirming if that exact file path matches` | The path exists and is the IOC source | repo tree | Correct | The doubt is resolvable: the path is correct. |

## Coverage gaps (omissions, not errors)

- Task 2 repeated the unsupported `1,018 resets` figure (claim 11) and dropped the "Not observed" rows (DGA, web shell) that the
  Week 3 table has.
- Task 3 never mentions the Pikabot C2 finding, the main Week 3 result (126 TLS connections, 21
  non-standard-port destinations, suspected C2 at medium confidence).
- Task 1 returned 8 of the 41 IOC rows, and its last row is cut off mid-line in the raw output, so the IOC table in the final report was rebuilt from
  `iocs.csv` rather than taken from the model.
- Task 4 asked for 6 recommendations; the model gave 5 plus three "unsure" notes.

## Errors that mattered

1. `-sS -V -O` instead of `-sS -sV -O` (claim 10). In a report this is a wrong Nmap command line a
   reader could try.
2. "Lab simulations" applied to the malware captures (claim 24). This changes what the project
   analysed and had to be fixed before the summary could be used.
3. "2026-11-23 is in the future" (claim 33). A confident, wrong statement about a date that is in the source; the model cannot be trusted with anything that needs "now".
5. "SID 3000006 only catches FIN+SYN+PSH+URG" (claim 28). The rule matches any SYN+FIN packet, so the model misstated what the rule does.
4. `1,018 resets` (claim 11). A figure that appears in the Week 3 MITRE table but is not supported by any
   log, filter or report; the model repeated it without checking.

## What the model did well

- Every indicator it printed exists in `iocs.csv`, with the right sample and confidence.
- It preserved defanging, hashes and ports exactly.
- It kept "suspected" for the C2 and never claimed Cobalt Strike was confirmed.
- Its doubts about the stale Suricata log and the IOC file path were both real and correct.

## Batch 2: eight more runs (2026-11-28, evening)

Model: `qwen3.5:9b` via Ollama, run by a script with fixed settings: temperature 0, seed 42, context 16384,
thinking off (`logs/run-log-batch2.csv`). Inputs were pasted by the script from the same repository files.
Every claim below was checked against the source file named in the table. Result values are the same as above.

### Batch 2 summary

| Output | Prompt | Claims checked | Correct | Partly | Wrong | Invented |
|---|---|---|---|---|---|---|
| `P1-summary.md` | P1 Per-sample summary | 8 | 6 | 2 | 0 | 0 |
| `P3-alert-triage.md` | P3 Alert triage | 25 | 20 | 5 | 0 | 0 |
| `P4b-ioc-table-full.md` | P4 re-run, every row | 41 | 41 | 0 | 0 | 0 |
| `P5-ioc-note-row1.md` | P5 IOC write-up | 3 | 1 | 2 | 0 | 0 |
| `P6-c2-assessment.md` | P6 C2 assessment | 16 | 13 | 2 | 1 | 0 |
| `P7-exfil-assessment.md` | P7 Exfiltration assessment | 12 | 12 | 0 | 0 | 0 |
| `P10-limitations.md` | P10 Limitations check | 6 | 0 | 4 | 2 | 0 |
| `P11-rules.md` | P11 Rule explanation | 17 | 13 | 3 | 1 | 0 |
| **Batch 2 total** | | **128** | **106** | **18** | **4** | **0** |
| Batch 1 total (above) | | 34 | 25 | 4 | 5 | 0 |
| **All twelve runs** | | **162** | **131** | **22** | **9** | **0** |

No IP, domain or hash was invented. Two ports (80 and 990) came from general knowledge, not from the sources (claims 37 and 149). The wrong claims are one wrong "Confirmed" label on a suspected C2 server, one misread of what a Suricata
threshold does, and two P10 findings that argue against wording the report does not use.

### Reference values used in batch 2

| Item | True value | Source |
|---|---|---|
| IOC rows in `iocs.csv` | **41** data rows (26 IP, 5 domain, 2 JA3, 2 file, 1 each of URL, SHA256, SMTP helo, email, email subject, user-agent) | `iocs.csv` |
| Pikabot C2 verdict | suspected C2, medium confidence; Cobalt Strike not confirmed | Week3 report 2, 2.4 |
| JA3 rule split | SID 3000004: 126 alerts (125 to the C2, 1 false positive to 20.189.173.18); SID 3000005: 125 alerts | Week3 report 2, 2.2 |
| Exfiltration | AgentTesla FTP 883 B; VIP Recovery SMTP 1,562 B and 100,267 B, no STARTTLS | Week3 report 2, 4.1 and 4.2 |
| SID 3000006 threshold | `type limit, track by_src, count 1, seconds 60` (limits repeat alerts; it does not hide slow probes) | `lab-rules.rules` |

### P1: per-sample summary (`P1-summary.md`)

The prompt asked for 8 lines; the model gave 8, but one combined summary of the three captures rather than
one sample.

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 35 | Three captures show AgentTesla FTP exfiltration, VIP Recovery SMTP exfiltration and TA577/Pikabot suspicious TLS activity | Same | `protocol-analysis.md` 1, 5 | Correct | |
| 36 | Hosts: `10.1.31.101`, `10.0.0.101`, `10.0.0.10`; external `93.89.225.40`, `208.91.198.143`, `149.28.100.66`, `207.246.99.159` | All present (`10.0.0.10` is the internal server in the Pikabot capture) | `protocol-analysis.md` 3.1 to 3.3 | Correct | |
| 37 | Ports: FTP `21`/`56246`, SMTP `587`, HTTP `80`, TLS `443`, non-standard `5243`, `2967`, `1194` | All present except `80`, which the text never states (it says plain HTTP) | `protocol-analysis.md`; Week3 report 2 | **Partly** | Port 80 is a reasonable inference, not a stated fact. |
| 38 | Protocols: TCP, DNS, HTTP, FTP, SMTP, SMB, LDAP, Kerberos, DCE/RPC; TLS limits payload visibility | Same list (the SMB/LDAP/Kerberos/DCE/RPC part is the Pikabot capture only) | `protocol-analysis.md` 3.3 | Correct | |
| 39 | Evidence: Suricata true positives for AgentTesla/VIP Recovery, JA3 matches, Spamhaus-listed IP, high-frequency TLS polling | Same | `alert-review.md`; Week3 report 2 | Correct | |
| 40 | Confidence: confirmed for FTP/SMTP exfiltration, suspected for Pikabot C2 "due to encrypted traffic and low-confidence JA3 rules" | Verdict matches (suspected, medium). The basis is polling, 21 odd-port hosts with self-signed certs and a Spamhaus IP, not "encrypted traffic" | Week3 report 2, 2.4 | **Partly** | Right verdict, wrong reasons. |
| 41 | Cobalt Strike not confirmed; only JA3 and Spamhaus alerts | No Cobalt Strike or beacon signature fired | `alert-review.md` addendum | Correct | |
| 42 | TLS prevented direct inspection; Suricata ran offline so nothing was blocked | Same | `alert-review.md` addendum | Correct | |

### P3: alert triage (`P3-alert-triage.md`)

All 20 alert rows (3 AgentTesla, 12 VIP Recovery, 5 Pikabot) carry the same class and the same reason as
`alert-review.md`. The model then added five rows that are not Suricata alerts. They come from the report
text, but the prompt asked only for alerts.

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 43-45 | AgentTesla: SID 2063399 and 2029927 True Positive; SID 2047702 Informational | Same | `alert-review.md` 2 | Correct | 3 rows |
| 46-57 | VIP Recovery: SID 2060048 True Positive; 10 Informational (2043238, 2021378, 2039190, 2051430, 2051431, 2033967, 2071628, 2029322, 2033966, 2071627); 2071343 Suspicious / Needs Investigation | Same | `alert-review.md` 3 | Correct | 12 rows |
| 58-62 | Pikabot: 2028765 Suspicious / Needs Investigation; 2400032 True Positive; 2031231, 2260002, 2221010 Informational | Same (2400032 is "True Positive - IP reputation match only") | `alert-review.md` 4 | Correct | 5 rows |
| 63-67 | Extra rows "Cobalt Strike Detection: Not Observed", "TD.zip File Analysis: Suspicious", "Self-Signed Certificates: Informational (Hypothesis)", "VIP Recovery SMTP Delivery: True Positive", "AgentTesla FTP Transfer: True Positive" | Facts exist in the addendum and assessments, but none is a Suricata alert and two repeat an alert already listed | `alert-review.md` addendum, 3, 4 | **Partly** | 5 rows. Grounded, but outside the prompt. |

### P4b: IOC table, re-run asking for every row (`P4b-ioc-table-full.md`)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 68-108 | 41 rows, each with type, value, sample, confidence | A script compared every row with the CSV: 41 of 41 rows present, no row added or missing, type, value, sample and confidence all identical | `iocs.csv` | Correct | 41 rows. The email-subject value contains a `|`; the model kept it intact. |

This closes the coverage gap of the first run (8 of 41 rows). The only change was the instruction "include
every row, one row per line".

### P5: IOC note for the first CSV row (`P5-ioc-note-row1.md`)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 109 | `ftp[.]gizemetiket[.]com[.]tr` is a Domain associated with AgentTesla | Same | `iocs.csv` | Correct | |
| 110 | It matters because it was used for FTP uploads "during an attack campaign" with high confidence | Source: FTP server domain seen during AgentTesla-associated FTP upload activity, confidence high | `iocs.csv` | **Partly** | "Attack campaign" is the model's wording; the sources do not describe a campaign. |
| 111 | Seen in Zeek DNS and FTP logs on 2025-01-31T20:24:27Z, "confirmed as T1048.003" | Date and logs match; T1048.003 is the mapped technique, not something "confirmed" | `iocs.csv` | **Partly** | The mapping is right; "confirmed" is stronger than the CSV. |

### P6: C2 assessment (`P6-c2-assessment.md`)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 112 | Is this C2? Suspected, medium confidence | Same | Week3 report 2, 2.4 | Correct | |
| 113 | `TD.zip` delivered to `10.0.0.101` from `41.185.8.61`; VirusTotal pikabot label, 33/63 | Same | Week3 report 2, 2.1 | Correct | |
| 114 | Polling to `207.246.99.159:443`, SNI `masterunis.net`, mean 2.21 s, CV 0.61 | Same | Week3 report 2, 2.2 | Correct | |
| 115 | 21 hosts on non-standard ports (5243, 2967, 13724), no SNI, self-signed certificates, bursty | Same | Week3 report 2, 2.3 | Correct | |
| 116 | SID 3000004 and 3000005 alerted on JA3 `37f463bf4616ecd445d4a1937da06e19` | Same | Week3 report 2, 2.2 | Correct | |
| 117 | `154[.]211[.]12[.]126` is Spamhaus listed | Same | Week3 report 2, 2.4 | Correct | |
| 118 | Against: Cobalt Strike not confirmed, no beacon signature fired | Same | Week3 report 2, 2.4 | Correct | |
| 119 | Against: gaps "12-40 minutes" show non-periodic activity, so no fixed-interval beacon | The 12-40 minute gaps belong to the 5243 host, not to the 126 polls. The conclusion (not a fixed-interval beacon, CV 0.61) is right | Week3 report 2, 2.2, 2.3 | **Partly** | Right conclusion, mixed-up evidence. |
| 120 | Against: download shows delivery, not execution | Same | Week3 report 2, 2.1 | Correct | |
| 121 | Confidence reasoning: behaviour "strongly aligns with known C2 patterns for pikabot/Dridex variants" | Medium confidence. The Dridex JA3 rule "does not prove Dridex attribution" | `alert-review.md` 4 | **Partly** | The Dridex link and "strongly" are not in the sources. |
| 122 | Cobalt Strike: not confirmed | Same | Week3 report 2, 2.4 | Correct | |
| 123 | `10.0.0.101` confirmed as victim | Same | Week3 report 2, 2 | Correct | |
| 124 | `207.246.99.159` "Confirmed as C2 polling target" | The report calls it suspected C2, medium confidence | Week3 report 2, 2.4 | **Wrong** | Upgrades "suspected" to "confirmed". |
| 125 | `masterunis[.]net` confirmed in SNI | 125 of 126 connections carry it | Week3 report 2, 2.2 | Correct | |
| 126 | `TD.zip` confirmed delivered | Same | Week3 report 2, 2.1 | Correct | |
| 127 | SHA256 `83e9f14a...` for `TD.zip` | Same prefix | Week3 report 2, 2.1 | Correct | |

### P7: exfiltration assessment (`P7-exfil-assessment.md`)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 128-132 | AgentTesla: FTP; `93[.]89[.]225[.]40:21`; 883 bytes; clear text; file content not reviewed | Same | Week3 report 2, 4.1 | Correct | 5 claims |
| 133-137 | VIP Recovery: SMTP; `208[.]91[.]198[.]143:587`; 1,562 and 100,267 bytes (two sessions); unencrypted; queue acceptance is not delivery | Same | Week3 report 2, 4.2 | Correct | 5 claims. The two byte counts fix the slip seen in the first MITRE run. |
| 138-139 | Baseline uploads reached 3.48 MB to `52[.]19[.]6[.]74`; detection must rely on protocol and context | Same | Week3 report 2, 4.3 | Correct | 2 claims |

### P10: limitations check (`P10-limitations.md`)

The input was the final report. The model quoted real text each time, but its reasoning mixed up what the
report says with what the model itself got wrong, and two section numbers are off.

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 140 | Claim 1: "suspected command and control... not confirmed Cobalt Strike" implies a specific attribution to Cobalt Strike | The sentence says the opposite: Cobalt Strike was not confirmed. "Not mapped" is in section 5, not section 8 | `final-report.md` 1, 3.2, 5 | **Wrong** | The report is already hedged. No change needed. |
| 141 | Claim 2: sections 1 and 2 imply all samples are lab simulations | Section 1 says three public malware samples and one lab Nmap scan | `final-report.md` 1, 2 | **Wrong** | The report separates them. The model applied its own earlier error to the report. |
| 142 | Claim 3: the 125/126 split and "1 false positive" are too definite; says "approximately 125" | The counts are exact, from a replay. Fair point only that the split was measured on one capture | `final-report.md` 3.5; Week3 report 2, 5 | **Partly** | "Approximately" would make exact numbers vaguer. |
| 143 | Claim 4: "upload volume is a poor indicator" is strong given a 7-PCAP baseline; rewords to "average observed" | Valid caveat (section 7 says the baseline is small). But 3.48 MB is the maximum ("up to"), not an average | `final-report.md` 3.5, 7 | **Partly** | Useful point, wrong softer wording. |
| 144 | Claim 5: "1 false positive in 126" is a hard fact (repeats claim 3) | Quote is accurate; JA3 sensitivity to client updates is already in section 7 | `final-report.md` 6, 7 | **Partly** | Duplicate of claim 3. |
| 145 | Claim 6: "not observed" for DGA and web shell is too strong because payloads were not decrypted | DGA and web shell checks use DNS and HTTP metadata, not decrypted payloads. Real gap: Week 3 says DNS in the other two PCAPs was not checked | `final-report.md` 3.2, 5; Week3 report 2, 3 | **Partly** | Reason is wrong, but "checked only on the Pikabot PCAP" is worth stating. |

### P11: detection rule explanation (`P11-rules.md`)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 146 | 3000001 fires on 100 SYNs from one source in 10 s to the home network | Same | `lab-rules.rules` | Correct | |
| 147 | 3000001 misses scans under 100 "ports (or SYNs)"; triggers on busy single-port hosts | The rule counts SYNs, not ports, so "ports" is wrong; the busy-host false positive is in the notes | `4-detection-logic.md` 3 | **Partly** | |
| 148 | 3000002 detects outbound FTP `STOR` over port 21 | Same | `lab-rules.rules` | Correct | |
| 149 | 3000002 misses FTPS, `STOU`, `APPE` | `STOU`/`APPE` are not in the rule; FTPS is clear-text-only in the notes | `lab-rules.rules`; `4-detection-logic.md` 3 | **Partly** | Port 990 is general knowledge, not in the sources. |
| 150 | 3000003 detects outbound SMTP `DATA` on 25 or 587 | Same | `lab-rules.rules` | Correct | |
| 151 | 3000003 misses port 465 and non-standard SMTP ports | Same | `4-detection-logic.md` 3 | Correct | |
| 152 | 3000004 fires on JA3 `37f463bf4616ecd445d4a1937da06e19` to any external IP | Same | `lab-rules.rules` | Correct | |
| 153 | 3000004 misses updated clients, new C2 hashes, and "legitimate traffic that shares this hash" | First two are right. The third is a false positive, not a miss, and the measured one (20.189.173.18) is not named | `4-detection-logic.md` 3 | **Partly** | |
| 154 | 3000005 limits the JA3 to `207.246.99.159` | Same | `lab-rules.rules` | Correct | |
| 155 | 3000005 misses any other C2 server | Same | `4-detection-logic.md` 3 | Correct | |
| 156 | 3000006 detects SYN+FIN (`flags:SF+`) probes to the home network | Same | `lab-rules.rules` | Correct | |
| 157 | 3000006 misses other tools, probes to external networks, and "scans slower than one alert per source per minute (due to the threshold limit)" | The threshold limits repeat alerts to one per minute; it does not hide slow probes | `lab-rules.rules` | **Wrong** | Misreads `threshold: type limit`. The other two misses are correct. |
| 158 | Volume rules would miss AgentTesla (883 B) and VIP (100 KB): below 1 MB and 5x thresholds | Same (E3: 1 MB and 5x bytes in) | `4-detection-logic.md` 2 | Correct | |
| 159 | A low-CV rule would miss Pikabot polling (CV 0.61); interval-only rules can hit benign periodic traffic | Same | `4-detection-logic.md` 1 | Correct | |
| 160 | Rules fail on standard ports with valid SNI or certificates, or allow-listed destinations | Same | `4-detection-logic.md` 5 | Correct | |
| 161 | `detect.py` depends on Zeek log quality and judges encrypted channels by metadata only | Same | `4-detection-logic.md` 5 | Correct | |
| 162 | Baseline: 7 PCAPs, 871 packets, 0 alerts, weak evidence | Same | `4-detection-logic.md` 4, 5 | Correct | |

Claim numbers 35 to 162 above are the 128 batch 2 claims (a row with a range counts each claim in it).

### Batch 2: coverage gaps and errors that mattered

- P1 gave one combined summary, not one per sample, and left out the numbers a reader needs (883 B, 126 polls).
- P3 went past the prompt: five extra rows that are not Suricata alerts.
- P5 ran on one CSV row only; it shows the format, not coverage.
- Errors that mattered: P6 labels the C2 server "Confirmed" (claim 124); P11 misreads `threshold: type limit`
  as a blind spot for slow probes (claim 157); P10 raises two objections to wording the report does not use
  (claims 140, 141), so its output cannot be used without checking each quote.
- One useful catch from P10: the final report does not say that the DGA and web shell checks covered only the
  Pikabot capture.

### Prompt wording to use next time

- P1: "one summary per sample, 8 lines each".
- P3: "alerts only; do not add rows for anything that is not a Suricata alert".
- P6: "keep 'suspected' unless the text says 'confirmed'; keep the stated confidence".
- P10: "check each quote against the whole report before calling it too strong".
- P11: "explain `threshold` options as written; do not infer misses from them".
