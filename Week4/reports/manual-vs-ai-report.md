**DIGITAL EGYPT PIONEERS INITIATIVE (DEPI)**

Cyber Security Incident Response Analyst Track

**Network Threat Detection Project: Week 4**

**AI-Assisted Network Triage and Reporting**

*Final Report, including a Comparative Assessment of Manual and AI-Assisted Investigation*

Date of report: 28 November 2026 | Classification: Training project, public sample data

# 1\. Executive Summary

This report concludes the Network Threat Detection project. Four network captures were examined: three publicly available malware traffic samples and one controlled laboratory Nmap scan. In Weeks 1 to 3 the investigation was conducted manually using Wireshark, Zeek and Suricata. In Week 4, a locally hosted large language model (LLM) was introduced to summarise the findings, extract indicators of compromise (IOCs), map behaviour to MITRE ATT\&CK and draft recommendations. Every model statement was then verified by hand against the primary evidence.

Principal findings of the investigation:

  - AgentTesla exfiltrated data over clear-text FTP, and VIP Recovery exfiltrated data over clear-text SMTP without STARTTLS. Both were assessed with high confidence.

  - TA577 / Pikabot delivered a ZIP archive that is flagged by a majority of antivirus vendors, followed by 126 short TLS connections to a single server within 277 seconds. This is assessed as suspected command and control (C2) at medium confidence. Cobalt Strike was not confirmed.

  - The Nmap capture is a controlled laboratory simulation and does not represent an intrusion.

  - Six custom Suricata rules and a Python detector identify these behaviours and raised no alerts on the seven baseline captures (871 packets).

Principal findings of the comparative assessment:

  - Of 34 model claims that were verified, 26 were correct, 5 were partly correct, 3 were incorrect and none was fabricated.

  - The model reproduced structured data accurately but made errors in short technical strings, in reasoning about dates, and in generalisation across samples. It was unable to examine packets and could only restate what the manual reports contained.

  - The AI-assisted approach is therefore assessed as a useful drafting and summarisation aid, and not as a replacement for analyst investigation. Manual validation is a mandatory control.

All findings are derived from traffic metadata. Payloads were not decrypted or opened, and nothing in this report constitutes evidence of a confirmed breach.

# 2\. Scope, Objectives and Environment

Objectives of Week 4:

> 1\. Use a local LLM to summarise the PCAP findings of Weeks 2 and 3.
> 
> 2\. Build a prompt library for investigation and IOC documentation.
> 
> 3\. Validate every model output manually against the source evidence.
> 
> 4\. Produce this final report with an executive summary, recommendations and a comparison of manual and AI-assisted investigation.

| **Item**       | **Detail**                                                                                                                                                                                               |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Samples        | AgentTesla (2025-01-31); VIP Recovery (2025-01-31); TA577 / Pikabot (2023-12-18); laboratory Nmap capture (2,630 packets)                                                                                |
| Manual tooling | Wireshark 4.6.7; Zeek 9.0.1; Suricata 8.0.7 (Week 2) and 8.0.8 (Week 3) with Emerging Threats Open rules; Python 3                                                                                       |
| AI tooling     | Ollama with model qwen3.5:9b, executed locally on a Windows laptop (32 GB RAM)                                                                                                                           |
| Data handling  | All analysis was performed offline in an isolated environment. No malware was executed. The model received text only and never received a PCAP file. Credentials observed in captures remained redacted. |

# 3\. Summary of Findings (Manual Investigation, Weeks 2 and 3)

| **Sample**      | **Behaviour observed**                                                                                                                                                       | **Assessment**                                      |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- |
| Lab Nmap scan   | 1,069 SYN-without-ACK packets from 192.168.111.1 to 192.168.111.132 (40.6% of 2,630 packets); 20 FIN+SYN+PSH+URG operating-system probes to port 22; open ports 22 and 80    | Reconnaissance simulation, high confidence          |
| AgentTesla      | FTP STOR to 93.89.225.40; "226 Transfer complete"; 883 bytes in clear text                                                                                                   | Data exfiltration, high confidence                  |
| VIP Recovery    | SMTP DATA twice to 208.91.198.143:587; sessions of 1,562 B and 100,267 B; no STARTTLS                                                                                        | Data exfiltration, high confidence                  |
| TA577 / Pikabot | TD.zip (85,834 B) downloaded; 126 TLS connections to 207.246.99.159:443 in 277 s (SNI masterunis.net); 21 external hosts on non-standard ports with self-signed certificates | Delivery confirmed; suspected C2, medium confidence |

Detection results on replay: SID 3000001 and SID 3000006 each alerted once on the Nmap capture; SID 3000002 alerted once on AgentTesla; SID 3000003 alerted four times (two sessions) on VIP Recovery; SIDs 3000004 and 3000005 alerted 126 and 125 times on Pikabot, with one false positive from the JA3-only rule. The seven baseline PCAPs produced zero alerts. Upload volume proved to be a poor indicator, because both exfiltration cases were far below the 3.48 MB normal upload observed in the Week 1 baseline.

# 4\. AI-Assisted Triage Method

> 1\. A prompt was selected from the prompt library.
> 
> 2\. Only the listed input files or excerpts were supplied to the model.
> 
> 3\. The raw output was saved without editing.
> 
> 4\. Each claim was compared with the source file and classified as Correct, Partly correct, Wrong or Invented.
> 
> 5\. Only validated statements were reused in this report.

Four runs were completed on 28 November 2026:

| **Run** | **Task**                                 | **Output claims checked** |
| ------- | ---------------------------------------- | ------------------------- |
| Task 1  | IOC extraction from iocs.csv             | 8                         |
| Task 2  | MITRE ATT\&CK mapping of Week 3 evidence | 12                        |
| Task 3  | Executive summary of Weeks 2 and 3       | 6                         |
| Task 4  | Recommendations from validated findings  | 8                         |
| Total   |                                          | 34                        |

# 5\. Validation Results

| **Output**                | **Correct** | **Partly** | **Wrong** | **Invented** |
| ------------------------- | ----------- | ---------- | --------- | ------------ |
| Task 1: IOC table         | 8           | 0          | 0         | 0            |
| Task 2: MITRE mapping     | 10          | 1          | 1         | 0            |
| Task 3: Executive summary | 4           | 1          | 1         | 0            |
| Task 4: Recommendations   | 4           | 3          | 1         | 0            |
| Total (34 claims)         | 26 (76%)    | 5 (15%)    | 3 (9%)    | 0            |

Errors that mattered:

  - Incorrect command line. The model wrote "-sS -V -O" in place of "-sS -sV -O". A reader who copied it would run an invalid command.

  - Incorrect characterisation. The model stated that all traffic represented laboratory simulations. Only the Nmap capture is a simulation; the other three are real public malware captures analysed offline.

  - Incorrect temporal reasoning. The model judged a valid VirusTotal check date (2026-11-23) to be in the future. It has no clock and doubted a correct source value.

Partly correct statements concerned a single byte figure used for two SMTP sessions, an overly strong "block immediately" recommendation for a shared commercial mail host, a rule description narrower than the actual rule, and a claim that certain destinations matched no JA3 hash when they matched a low-confidence one.

# 6\. Comparison: Manual Investigation versus AI-Assisted Investigation

The two approaches were not run on equal terms. The manual investigation worked from packet-level evidence. The AI-assisted investigation worked only from the written results of the manual work. The comparison below should be read with that distinction in mind.

| **Criterion**               | **Manual investigation**                                                                                         | **AI-assisted investigation (qwen3.5:9b, local)**                                                                                   |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Evidence access             | Direct access to packets, Zeek logs and Suricata alerts                                                          | Text reports only; cannot see packets and cannot verify claims independently                                                        |
| Accuracy                    | Figures derived from tools and reproducible; one unsupported figure ("1,018 resets") was identified and excluded | 26 of 34 claims correct; 3 wrong; 5 partly correct; slips in flags, dates and counts                                                |
| Fabrication risk            | Low; every value traces to a log or capture                                                                      | No IP, domain, hash or port was invented in these runs, although the risk is inherent to a 9B model and was not eliminated          |
| Coverage and completeness   | Complete IOC list of 30 rows; DGA and web shell absence recorded                                                 | Partial: 8 of 30 IOC rows; omitted the Pikabot C2 finding from the executive summary; dropped "not observed" rows                   |
| Handling of structured data | Accurate but labour-intensive                                                                                    | Strong: copied table values, defanging and hashes faithfully                                                                        |
| Contextual judgement        | Applied caution on attribution (suspected C2, Cobalt Strike not confirmed) and on blocking shared infrastructure | Preserved "suspected" wording, but over-generalised "lab simulation" and used stronger blocking language than the evidence supports |
| Detection engineering       | Produced six Suricata rules and a Python detector, tested by replay                                              | Could advise on rule limits (for example SID 3000001 counts SYNs, not ports) but did not produce or test rules                      |
| Speed of drafting           | Slower; each summary written by the analyst                                                                      | Faster first drafts of summaries, tables and recommendations (durations were not recorded and are not quantified here)              |
| Reproducibility             | High; tools, versions and files are recorded                                                                     | Limited; temperature, context size, seed and exact model tag were not recorded, so a rerun may differ                               |
| Auditability                | Evidence chain from capture to conclusion                                                                        | Requires a separate validation table to establish trust in each statement                                                           |
| Data confidentiality        | Local analysis                                                                                                   | Local model; no finding data was sent to an online service                                                                          |

# 7\. Assessment

Where the AI-assisted approach added value. The model reproduced structured tables faithfully, kept defanged indicators and hashes intact, preserved the "suspected" qualifier for the C2 assessment, and raised two valid doubts: the saved Suricata log came from an earlier four-rule run, and a file path required confirmation. It also provided a fast starting draft for the executive summary and recommendations.

Where it fell short. It mistyped short technical strings, had no reliable sense of the current date, applied a qualifier from one sample to the whole dataset, and doubted solid evidence while repeating weak wording where the source asked for verification first. It cannot inspect packets, so its output is limited by the quality of the report it receives.

Overall conclusion. In this project, the AI-assisted method is best described as a force multiplier for documentation and not an independent investigator. The manual investigation established the facts; the model helped to express them. An analyst must remain responsible for every conclusion, and a validation step is required before any model output enters a report.

# 8\. Recommendations

> 1\. Alert on clear-text FTP uploads and on SMTP submission without STARTTLS from workstations to external servers (SID 3000002, SID 3000003, detect.py E1 and E2). Both exfiltration cases would be caught by protocol and context alone.
> 
> 2\. Alert on high-frequency TLS polling to one external IP and port (detect.py B1) and on TLS to non-standard ports without SNI (B3). This separates the Pikabot traffic from the baseline.
> 
> 3\. Enable JA3 in Suricata but pair the hash with a destination (SID 3000005 in preference to SID 3000004). JA3 alone produced one false positive in 126 alerts.
> 
> 4\. Change SID 3000001 to count distinct destination ports, or add a port condition. Extend flag-combination coverage beyond SYN+FIN.
> 
> 5\. Verify reputation before blocking. tsdandassociates.co.sz may be a compromised legitimate site, and 208.91.198.143 is a commercial mail host; a blanket block may interrupt legitimate mail. Blocking the FTP server IP, the file hash and the FTP domain carries lower risk.
> 
> 6\. Do not use upload size as a detection signal, since both exfiltration volumes are below normal baseline uploads.
> 
> 7\. Re-tune all thresholds on a real network before production use.
> 
> 8\. Adopt a controlled procedure for AI use: local models for sensitive data; one figure per row and one row per session in prompts; character-by-character checking of commands and flags; manual date checks; and recording of model tag, version and settings for every run.
> 
> 9\. Treat every model output as a draft until a validation table has been completed and reviewed by an analyst.

# 9\. Limitations

  - The study covers three public malware captures and one laboratory capture. Rules tuned on three samples fit those samples and will not generalise without further testing.

  - Findings rest on metadata. Encrypted payloads and uploaded files were not inspected, and attribution relies on reputation and traffic shape.

  - The baseline is small: seven PCAPs, 871 packets, one home-network host captured at night. Zero alerts on this baseline is weak evidence about false positives.

  - Rules 3000004 and 3000005 are IOC based and can be evaded by a new server or a client update.

  - Suricata ran offline, so all alerts show the action "allowed" and blocking was not tested.

  - The saved Week 3 Suricata logs come from the earlier four-rule run; the six-rule replay results quoted here are those recorded in the Week 3 reports, and the saved logs require a refresh.

  - The Week 3 figure of "1,018 resets" is not supported by any filter, log or report in the repository and is excluded.

  - The AI comparison rests on one model, four runs and 34 claims. Model settings were not recorded and timing was not measured, so the results do not support general claims about LLMs or about speed.

# Appendix: Source Material

Project repository teamdepi2026/SOC-Network-Detection1: Week 2 reports and iocs.csv; Week 3 reports, detection rules and detect.py; Week 4 prompt library, raw model outputs (ai-outputs), validation table (validation/validation-table.md), run notes and final report.
