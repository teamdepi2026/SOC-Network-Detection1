# Network Traffic Analysis & C2/Exfiltration Detection – Final SOC Report (Week 4)

Author: Week 4 team | Team: DEPI | Date: 2026-11-28
Status: final. Every number below comes from the Week 2 and Week 3 files in this repository and was
checked against them on 2026-11-28. Suricata counts are the ones recorded in the Week 3 reports; the saved logs still need a refresh (section 7). Some packet-level details in the Week 3 C2 report were read from screenshots and are marked there for a re-check against the PCAP. AI-written text was only used after it passed `validation/validation-table.md`.

## 1. Executive Summary

Four captures were analysed: three public malware traffic samples and one lab Nmap scan. AgentTesla sent a file out over clear-text FTP and VIP Recovery sent two messages out over clear-text SMTP; both were rated high
confidence. TA577 / Pikabot downloaded a VirusTotal-flagged ZIP and then polled one server 126 times
in 277 seconds over TLS; that is assessed as suspected command and control at medium confidence, not
confirmed Cobalt Strike. The Nmap scan is a controlled lab simulation, not an intrusion. Six Suricata rules catch these behaviours on the captures they were built from and raised no alerts on the seven baseline captures. A Python detector covers the same behaviours but has not yet been run on the baseline. All findings come from metadata: payloads were not decrypted or opened, so nothing here is
evidence of a confirmed breach.

## 2. Scope and Method

- Samples: AgentTesla (2025-01-31), VIP Recovery (2025-01-31), TA577 / Pikabot (2023-12-18) and a lab
  Nmap capture (2,630 packets).
- Tools: Wireshark 4.6.7, Zeek 9.0.1, Suricata 8.0.7 (Week 2) and 8.0.8 (Week 3) with Emerging
  Threats Open rules (updated 2026-11-06), Python 3, Ollama running `qwen3.5:9b` locally.
- All analysis was offline in an isolated environment. No malware was executed.
- AI use: the model summarised text reports only; it never saw a PCAP. Each output was checked by
  hand against the source files before anything was reused (section 8).

## 3. Findings

### 3.1 Nmap scan (lab simulation)

- 1,069 SYN-without-ACK packets from `192.168.111.1` to `192.168.111.132`, out of 2,630 packets in the
  capture (40.6%), all from source port 38152, Win=1024, MSS=1460.
- 20 OS-fingerprinting probes with FIN+SYN+PSH+URG set (an invalid flag combination), all to port 22,
  from 5 source ports with 1 original and 3 retransmissions each.
- Open ports 22 and 80; HTTP probes `GET /nmaplowercheck?`, `/HNAP1`, `/evox/about`, `POST /sdk`.
- Detected by SID 3000001 (1 alert) and SID 3000006 (1 alert) on replay. SID 3000006 gives 1 alert for the 20 probes because of its limit of 1 alert per source per 60 s.

### 3.2 TA577 / Pikabot: delivery and suspected C2

- Victim `10.0.0.101` downloaded `TD.zip` (85,834 bytes) from `41.185.8.61`
  (`tsdandassociates.co.sz`), SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a`,
  at 2023-12-18 17:33:58 UTC. VirusTotal flags it with 33/63 vendors and a pikabot family label
  (checked 2026-11-23). This shows delivery, not execution.
- 126 short TLS connections to `207.246.99.159:443` in 277 s starting 18:58:07 UTC, about 84 minutes
  after the download. 125 carry SNI `masterunis.net`; the first has none. Mean interval 2.21 s,
  median 2.12 s, coefficient of variation 0.61: high-frequency polling with jitter, not a fixed
  beacon.
- 21 external hosts on non-standard ports (for example 5243, 2967, 13724, 1194) with no SNI and
  self-signed certificates with random-looking common names. They account for 51 of the 52
  Dridex-rule JA3 alerts; Spamhaus DROP-listed `154.211.12.126` is among them.
- The strongest anomaly in the capture: two identical responses of about 2.15 MB each (about 4.3 MB in total) from `149.28.100.66:5243`, a download from a non-standard port (`protocol-analysis.md` 3.4).
- DGA not observed: 10 NXDOMAIN replies, all for `wpad.sneakytree.farm` (Windows proxy discovery answered by the internal DNS server). Web shell not observed: 27 HTTP requests (3 to the delivery IP `41.185.8.61`, 24 SSDP `M-SEARCH` to `239.255.255.250`), none
  to `.php` or `.aspx`; the victim is a client, not a server. Both checks cover the Pikabot capture only; DNS in the other two captures was not checked.
- Assessment: suspected C2, medium confidence. Cobalt Strike was not confirmed.

### 3.3 AgentTesla: FTP exfiltration (content not reviewed)

- Victim `10.1.31.101` sent FTP `STOR` to `93.89.225.40:21` at 20:24:29 UTC and the server answered
  `226 Transfer complete` 0.34 s later. The data connection on port 56246 carried 883 bytes.
- File name pattern `PW_<user>-DESKTOP-WE9H2FM_2025_01_31_20_24_25.html`; the user part is masked and
  the content was not reviewed. FTP is clear text.
- Detected by SID 3000002 (1 alert).

### 3.4 VIP Recovery: SMTP exfiltration (content not reviewed)

- Victim `10.1.31.101` sent SMTP `DATA` twice to `208.91.198.143:587` (`us2.smtp.mailhostbox.com`).
  Sessions of 1,562 B (3.4 s) and 100,267 B (96.7 s). Both were answered `250 2.0.0 Ok: queued`.
- No STARTTLS, so the transfer was unencrypted. Queue acceptance is not proof of delivery.
- The same host name `DESKTOP-WE9H2FM` appears in both 2025-01-31 captures, so they appear to come
  from the same victim environment.
- Detected by SID 3000003 (4 alerts over 2 sessions).

### 3.5 Detection results

| Capture | Rule alerts |
|---|---|
| nmap-scan.pcapng | SID 3000001 x1, SID 3000006 x1 |
| Pikabot | SID 3000004 x126 (125 to the suspected C2, 1 to `20.189.173.18` (a different server with the same client JA3, treated as a false positive; ownership not verified)), SID 3000005 x125 |
| AgentTesla | SID 3000002 x1 |
| VIP Recovery | SID 3000003 x4 |
| 7 Week 1 baseline PCAPs (871 packets) | 0 |

The table lists the six custom Suricata rules only. The Python detector (`detect.py`) replay gave: Pikabot, B1 for `207.246.99.159:443` plus 21 B3 findings (22 in total); AgentTesla, E1; VIP Recovery, E2 twice. `detect.py` has not been run on the baseline (`4-detection-logic.md` section 4).

Upload volume is a poor indicator: both exfiltration cases are far below the 3.48 MB normal upload
seen in the Week 1 baseline.

### 3.6 Rule coverage matrix

What each custom Suricata rule covers, what it misses, and what was measured. Values are from `Week3/reports/4-detection-logic.md` sections 3 and 4 and `Week3/detection/lab-rules.rules`. "Measured" means replay on the original capture only; there is no hold-out test, so true and false positive rates are not claimed.

| SID | Behaviour covered | Measured result | Known false positive | Known gap |
|---|---|---|---|---|
| 3000001 | 100 SYNs from one source in 10 s (scan) | 1 alert on `nmap-scan.pcapng`; 0 on baseline | A busy client with many connections can trigger it | Counts SYNs, not distinct ports; a slow scan under the threshold is missed |
| 3000002 | Outbound FTP `STOR` to an external server | 1 alert on AgentTesla | None measured | Clear-text FTP only |
| 3000003 | Outbound SMTP `DATA` on port 25 or 587 | 4 alerts on VIP Recovery (2 sessions) | None measured | Port 465 (TLS) not seen |
| 3000004 | Pikabot polling JA3 | 126 alerts on Pikabot | 1 alert to `20.189.173.18` (same client JA3, different server) | JA3 changes with client updates |
| 3000005 | Same JA3 to `207.246.99.159` only | 125 alerts, 0 false positives | None measured | IOC rule: one known IP, misses new infrastructure |
| 3000006 | SYN+FIN illegal flags (`flags:SF+`) | 1 alert for the 20 probes (limit 1 per source per 60 s, by design) | None measured | Catches this Nmap `-O` style probe, not other fingerprinting tools |

All six rules gave 0 alerts on the 7 baseline captures (871 packets), which is weak evidence about false positives.

## 4. IOC Table

All values below were checked against `DEPI-Week2-final/Week2/reports/iocs.csv` on 2026-11-28.
Values are shown in code formatting, not defanged, so they copy cleanly. The CSV holds the full list of 41 rows with evidence, first-seen times and MITRE
technique for each.

| Type | Value | Sample | Confidence |
|---|---|---|---|
| IP | `93.89.225.40` | AgentTesla | high |
| Domain | `ftp.gizemetiket.com.tr` | AgentTesla | high |
| IP | `208.91.198.143` | VIP Recovery | high |
| Domain | `us2.smtp.mailhostbox.com` | VIP Recovery | high |
| IP | `41.185.8.61` | Pikabot | high |
| Domain | `tsdandassociates.co.sz` | Pikabot | high |
| File | `TD.zip` | Pikabot | high |
| SHA256 | `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a` | Pikabot | high |
| IP | `207.246.99.159` | Pikabot | medium |
| Domain | `masterunis.net` | Pikabot | medium |
| JA3 | `37f463bf4616ecd445d4a1937da06e19` | Pikabot | low |
| JA3 | `51c64c77e60f3980eea90869b68c58a8` | Pikabot | low |
| IP | `149.28.100.66` (port 5243) | Pikabot | medium |
| IP | `154.211.12.126` (port 2967, Spamhaus listed) | Pikabot | medium |
| Domain | `shakyastatuestrade.com` | Pikabot | low |
| IP | `143.95.249.177` | Pikabot | low |

## 5. MITRE ATT&CK Mapping

| Tactic | Technique | Evidence | Confidence |
|---|---|---|---|
| Reconnaissance | T1595 Active Scanning | 1,069 SYNs from one host to one target, lab Nmap `-sS -sV -O` style scan | High (simulation) |
| Reconnaissance | T1592 Gather Victim Host Information | 20 FIN+SYN+PSH+URG OS probes to port 22 | Medium |
| Discovery | T1046 Network Service Discovery | ports 22 and 80, four HTTP probes | High (simulation) |
| Command and Control | T1105 Ingress Tool Transfer | `TD.zip` download from `41.185.8.61` | High |
| Command and Control | T1071.001 Web Protocols | 126 TLS connections to `masterunis.net` | Medium (suspected) |
| Command and Control | T1571 Non-Standard Port | 21 hosts on ports such as 5243, 2967, 13724, 1194 | Medium |
| Command and Control | T1573 Encrypted Channel | self-signed certificates, no SNI | Low-Medium |
| Exfiltration | T1048.003 Over Unencrypted Non-C2 Protocol | FTP `STOR` (883 B); SMTP `DATA` (1,562 B and 100,267 B) | High |

Not observed: T1568.002 DGA, T1505.003 Web Shell.
Not mapped because the evidence does not support it: execution of `TD.zip`, credential theft,
Cobalt Strike.

## 6. Recommendations

1. Alert on clear-text FTP uploads and on SMTP submission without STARTTLS from workstations to
   external servers (SID 3000002, SID 3000003, `detect.py` E1 and E2). Both exfiltration cases in
   this project would be caught by protocol and context alone (3.3, 3.4).
2. Alert on high-frequency TLS polling to one external IP:port (`detect.py` B1) and on TLS to
   non-standard ports without SNI (B3). These rules fit the Pikabot behaviour in 3.2. They have not yet been run on the baseline, and Week 3 expects possible hits on ports 5222 and 5228 that would need an allow list.
3. Enable JA3 in Suricata but always pair the hash with a destination (SID 3000005, not 3000004). JA3 alone produced 1 alert to a different server (treated as a false positive) in 126 alerts, measured on one capture (3.5).
4. Change SID 3000001 to count distinct destination ports instead of total SYNs, or keep the count and
   add a port condition. Extend flag-combination coverage beyond SYN+FIN, since SID 3000006 matches
   only that one illegal combination (3.1, section 7).
5. Before blocking, verify reputation. `tsdandassociates.co.sz` may be a compromised legitimate
   site, and `208.91.198.143` is a commercial mail host, so a blanket IP block can cut legitimate
   mail from that provider. Blocking the FTP server IP, the file hash and the FTP domain is lower-risk, but confirm the FTP host is not a compromised legitimate server first; for the mail host, report the abuse to the provider and verify ownership before any block (3.2, 3.4).
6. Do not rely on upload size alone as a detection signal. The exfiltration volumes are far below normal
   baseline uploads, so a volume rule on its own would miss both cases (3.5).
7. Re-tune every threshold on a real network before production use, and keep manual validation of LLM
   output as a required step (section 8).

## 7. Limitations

- Three public malware PCAPs and one lab capture. Nothing here is a live network, and rules tuned on
  three samples are fitted to those samples; they may not generalise without further tuning. This is the main
  weakness of the week and is stated as such.
- Metadata only. Encrypted payloads and uploaded files were not inspected, so attribution rests on
  reputation and traffic shape. Nothing is a confirmed breach.
- The baseline is small: 7 PCAPs, 871 packets, one host on a home network captured at night. Baseline size is not reconciled. Week 3 records 7 PCAPs with 871 packets; the Week 2 addendum quotes a Week 1 baseline of 279,111 packets over 33 min 51 s. The sources do not say which capture each figure describes. This is a documented limitation: the figures sit in Week 2 and Week 3 files, which are outside this folder and unchanged. Zero
  alerts there is weak evidence about false positives.
- Rules 3000004 and 3000005 are IOC based (one JA3, one IP). A new server or a client update evades
  them.
- SID 3000001 counts SYNs, not distinct ports, so a busy client can trigger it and a slow scan can
  evade it. SID 3000006 only matches the illegal SYN+FIN combination.
- Suricata ran offline on PCAPs, so every alert shows action `allowed`; no blocking was tested.
- `fast.log` shows 18:18 and Wireshark shows 23:18 for the same scan event. The difference is the
  display timezone, not a second event.
- The saved logs in `Week3/logs/suricata/` came from the earlier four-rule run. The six-rule replay
  results quoted here are the ones recorded in the Week 3 reports; the saved logs still need a
  refresh.
- The Week 3 MITRE table lists "1,018 resets" for the scan. No filter, log or report in the
  repository supports that number, so it is not used in this report.
- The model cannot see packets. It restates text, so its output is only as good as the report it was
  given, and it can still corrupt that (section 8).

## 8. AI-Assisted Triage and Validation

- Model: `qwen3.5:9b` via Ollama, running locally on the Windows laptop. Temperature, context size and
  seed were not recorded for the first four runs; they were driven by hand from PowerShell, so those settings
  are unknown. That is a reproducibility gap: a rerun cannot be guaranteed identical.
- Prompts: `prompts/prompt-library.md`. The four outputs used here are P4 (IOC extraction), P8 (MITRE
  mapping), P2 (executive summary) and P9 (recommendations). Raw outputs: `ai-outputs/` (model text unchanged; each file has a title and a short header added).
- Validation: `validation/validation-table.md`, 34 claims checked one by one against the Week 2 and
  Week 3 files.
- Result: 25 correct, 4 partly correct, 5 wrong, 0 invented. No IP, domain or hash was made up. The first MITRE run did print one figure ("1,018 resets") that the Week 3 table lists but no source supports.
- Second batch: eight more prompts (P1, P3, P4 re-run, P5, P6, P7, P10, P11) ran from a script with fixed
  settings (temperature 0, seed 42, context 16384, 22 to 422 s per run). 128 claims: 106 correct, 18 partly correct, 4 wrong, with no IP, domain or hash invented (two ports, 80 and 990, came from general knowledge and are not in the sources). Across all twelve runs: 162 claims, 131 correct, 22 partly, 9 wrong.
  The re-run of P4 asking for every row returned all 41 IOC rows, all correct. The wrong claims in batch 2:
  a suspected C2 server labelled "Confirmed", a misreading of a Suricata `threshold`, and two P10 objections
  to wording the report does not use. Details in `validation/validation-table.md`.
- The five wrong claims in the first batch:
  1. `-sS -V -O` instead of `-sS -sV -O` for the Nmap scan.
  2. "the active traffic represents lab simulations" applied to the three malware captures, which are
     real public malware traffic analysed offline. Only the Nmap capture is a simulation.
  3. "the VirusTotal date 2026-11-23 is in the future". It was five days in the past; the model has no
     clock and reasoned itself into distrusting a valid date.
  4. "1,018 resets" in the MITRE output. The figure is in the Week 3 MITRE table, but no log, filter or report supports it, so it should not have been repeated.
  5. "SID 3000006 only catches FIN+SYN+PSH+URG". The rule matches any SYN+FIN packet.
- Lessons:
  - The model copies tables faithfully. All 8 IOC rows came back with the right value, sample and
    confidence, and it kept defanging and hashes intact.
  - It still mistypes short technical strings it was given, so command lines and flags must be checked
    character by character.
  - It cannot reason about time or "now". Dates must be checked against the calendar.
  - It over-generalises a qualifier from one sample to a whole dataset ("lab simulation").
  - It hedges in the wrong direction: it doubts solid evidence (a high-confidence IOC domain) and
    repeats weak wording ("block immediately") where the source asks for verification first.
  - Ask for one figure per row and one row per session. Numeric slips in the first batch: one number standing for two sessions, and a repeated "1,018 resets" that no source supports.

## 9. Comparison: Manual Investigation versus AI-Assisted Investigation

The two approaches were not run on equal terms. The manual investigation worked from packet-level
evidence; the AI-assisted investigation worked only from the written results of that manual work.
The comparison below should be read with that distinction in mind.

| Criterion | Manual investigation | AI-assisted investigation (`qwen3.5:9b`, local) |
|---|---|---|
| Evidence access | Direct access to packets, Zeek logs and Suricata alerts | Text reports only; cannot see packets and cannot verify claims independently |
| Accuracy | Figures derived from the tools and reproducible; one unsupported figure ("1,018 resets") was identified and excluded | 131 of 162 claims correct, 22 partly correct, 9 wrong; slips in flags, dates and counts |
| Fabrication risk | Low; values were traced to logs, captures or reports, with the exceptions listed in section 7 (one unsupported figure, "1,018 resets", and screenshot-derived details) | No IP, domain, hash or port was invented in these runs, but the risk is inherent to a 9B model and was not eliminated |
| Coverage and completeness | Complete IOC list of 41 rows; DGA and web shell absence recorded | Partial in the first run: 8 of the 41 IOC rows (a re-run asking for every row returned all 41); the Pikabot C2 finding is missing from its executive summary; the "not observed" rows were dropped |
| Handling of structured data | Accurate but labour-intensive | Strong: copied table values, defanging and hashes faithfully |
| Contextual judgement | Applied caution on attribution (suspected C2, Cobalt Strike not confirmed) and on blocking shared infrastructure | Preserved the "suspected" wording, but over-generalised "lab simulation" and used stronger blocking language than the evidence supports |
| Detection engineering | Produced six Suricata rules and a Python detector, tested by replay | Could point out rule limits (for example that SID 3000001 counts SYNs, not ports) but produced and tested no rules |
| Speed of drafting | Slower; every summary written by the analyst | Faster first drafts of summaries, tables and recommendations. The eight batch 2 runs took 22 to 422 s each (1,922 s in total); manual time was not recorded, so no ratio is claimed |
| Reproducibility | Good for the documented commands, tool versions and files; screenshot-derived details still need a PCAP re-check | Mixed; the first four runs did not record temperature, context size, seed or exact model tag. Batch 2 recorded temperature 0, seed 42, context 16384 |
| Auditability | Evidence chain from capture to conclusion | Requires a separate validation table to establish trust in each statement |
| Data confidentiality | Local analysis | Local model; no finding data was sent to an online service |

Overall, the AI-assisted method is best described as a drafting aid for documentation, not an
independent investigator. The manual investigation established the facts; the model helped to
express them. An analyst remains responsible for every conclusion, and the validation step in
section 8 is required before any model output enters a report.

## Glossary

- **C2 (command and control):** the server an infected machine talks to for instructions.
- **IOC (indicator of compromise):** a value such as an IP, domain or hash that points to malicious activity.
- **JA3:** a fingerprint of how a client starts a TLS connection.
- **SNI:** the server name a client sends at the start of a TLS connection.
- **DGA:** domain generation algorithm, used by some malware to create many domain names.
- **STARTTLS:** the SMTP command that upgrades a mail connection to encryption.
- **CV (coefficient of variation):** spread of the intervals divided by their mean; low means regular timing.
- **SID:** the Suricata rule number. SIDs 3000001 to 3000006 are this project's rules.
- **Baseline:** normal traffic from Week 1, used to check that the rules do not fire on harmless activity.

## Appendix: Source Files

- `DEPI-Week2-final/Week2/reports/` (protocol-analysis, alert-review, behavioral-context, iocs.csv)
- `DEPI-Week2-final/Week2/README.md` (addendum, reproduction: Zeek 9.0.1, Suricata 8.0.7)
- `Week3/reports/` (1 to 4), `Week3/detection/` (detect.py, lab-rules.rules), `Week3/README.md`
