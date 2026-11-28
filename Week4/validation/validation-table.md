# Week 4 – Manual Validation of Model Output

Model: `qwen3.5:9b` via Ollama (local). Raw outputs: `../ai-outputs/` (unedited).
Checked by hand on 2026-11-28 against the Week 2 and Week 3 files in this repository.

Result values: **Correct** (matches the source), **Wrong** (the source says something else),
**Partly** (right idea, wrong or incomplete detail), **Invented** (not in any source).

Source files used for the check: `Week3/README.md`, `Week3/reports/1-scan-detection-report.md`,
`Week3/reports/2-c2-exfiltration-analysis.md`, `Week3/reports/3-mitre-attack-mapping.md`,
`Week3/reports/4-detection-logic.md`, `Week3/detection/lab-rules.rules`,
`DEPI-Week2-final/Week2/README.md`, `DEPI-Week2-final/Week2/reports/iocs.csv`.

## Summary

| Output | Prompt | Claims checked | Correct | Partly | Wrong | Invented |
|---|---|---|---|---|---|---|
| `task1-ioc-table.md` | P4 IOC extraction | 8 | 8 | 0 | 0 | 0 |
| `task2-mitre.md` | P8 MITRE mapping | 12 | 10 | 1 | 1 | 0 |
| `task3-exec-summary.md` | P2 Executive summary | 6 | 4 | 1 | 1 | 0 |
| `task4-recommendations.md` | P9 Recommendations | 8 | 4 | 3 | 1 | 0 |
| **Total** | | **34** | **26** | **5** | **3** | **0** |

Nothing was invented: every IP, domain, hash, port and count the model printed exists in a source
file. The errors are transcription slips, one wrong inference about a date, and one characterisation
that over-generalised "lab simulation" to the malware captures.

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

Every value, sample label and confidence level matches the CSV. The output returned 8 of the 30 IOC
rows (no JA3, file, URL, SHA256, SMTP or user-agent rows), so the extraction is faithful but not
complete; see Coverage gaps below.

### task2-mitre.md (P8)

| # | Model claim (as written) | Source value | Source file | Result | Note |
|---|---|---|---|---|---|
| 9 | `T1595: 1,069 SYN packets from one host to one target` | 1,069 SYN-without-ACK packets, one source to one target | `1-scan-detection-report.md` 3.1 | Correct | |
| 10 | `in a lab Nmap scan (-sS -V -O)` | `-sS -sV -O` style scan | `1-scan-detection-report.md` 1 | **Wrong** | `-V` is not Nmap's version-detection flag; the source says `-sV`. |
| 11 | (omitted) `1,018 resets` | The figure is in the Week 3 MITRE table, but no filter, log or report in the repo supports it | `3-mitre-attack-mapping.md` | Omitted by the model | Left out of the final report because it cannot be re-derived from anything committed. |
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
| 28 | `SID 3000006 only catches FIN+SYN+PSH+URG` | Rule matches `flags:SF+`, i.e. any SYN+FIN packet | `lab-rules.rules`; `4-detection-logic.md` 3 | **Partly** | It matches SYN+FIN, not only the four-flag probe. The advice to cover other probe types is still right. |
| 29 | `Block IP 208[.]91[.]198[.]143 immediately ... but verify the ownership of domain us2[.]smtp[.]mailhostbox[.]com before blocking it globally` | The IP is a commercial mail host (`mailhostbox`) abused as an exfiltration channel; sources say verify before blocking | `iocs.csv`; Week3 report 2, 4.2 | **Partly** | Blocking a shared mail provider's IP can cut legitimate mail; the source's caution applies to the host, not only the domain. |
| 30 | `Block IP 93[.]89[.]225[.]40 and SHA256 83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a ... may break legitimate access if it is not fully associated with the threat` | IP and full hash match; the FTP domain is a high-confidence IOC | `iocs.csv` | Correct | The hedge on the domain is weaker than the evidence, which rates it high confidence. |
| 31 | `Monitor TLS ... for self-signed certificates with no SNI and random-looking CN on non-standard ports ... even though they do not match a specific JA3 hash` | Those 21 destinations matched JA3 `51c64c77...` (51 of the 52 Dridex-rule alerts) | Week3 report 2, 2.3; `iocs.csv` | **Partly** | The monitoring advice is right; the claim that they match no JA3 is wrong. They matched a low-confidence JA3, just not the polling one. |
| 32 | `logs/suricata/nmap-scan-fast.log came from an earlier four-rule run and the current log should be refreshed` | The saved log came from the four-rule run; re-run to refresh | `1-scan-detection-report.md` 4.2; Week3 README 8 | Correct | A real limitation, correctly reported as a doubt. |
| 33 | `VirusTotal was checked on 2026-11-23; this date is in the future` | 2026-11-23 is five days before this validation | `iocs.csv` | **Wrong** | The model had no clock. It invented a reason to distrust a valid date. |
| 34 | `DEPI-Week2-final/Week2/reports/iocs.csv ... without confirming if that exact file path matches` | The path exists and is the IOC source | repo tree | Correct | The doubt is resolvable: the path is correct. |

## Coverage gaps (omissions, not errors)

- Task 2 dropped the `1,018 resets` figure and the "Not observed" rows (DGA, web shell) that the
  Week 3 table has.
- Task 3 never mentions the Pikabot C2 finding, the main Week 3 result (126 TLS connections, 21
  non-standard-port destinations, suspected C2 at medium confidence).
- Task 1 returned 8 of the 30 IOC rows, so the IOC table in the final report was rebuilt from
  `iocs.csv` rather than taken from the model.
- Task 4 asked for 6 recommendations; the model gave 5 plus three "unsure" notes.

## Errors that mattered

1. `-sS -V -O` instead of `-sS -sV -O` (claim 10). In a report this is a wrong Nmap command line a
   reader could try.
2. "Lab simulations" applied to the malware captures (claim 24). This changes what the project
   analysed and had to be fixed before the summary could be used.
3. "2026-11-23 is in the future" (claim 33). A confident, wrong statement about a date that is in
   the source; the model cannot be trusted with anything that needs "now".

## What the model did well

- Every indicator it printed exists in `iocs.csv`, with the right sample and confidence.
- It preserved defanging, hashes and ports exactly.
- It kept "suspected" for the C2 and never claimed Cobalt Strike was confirmed.
- Its doubts about the stale Suricata log and the IOC file path were both real and correct.
