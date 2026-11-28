# Week 4 – AI-Assisted Network Triage & Reporting

## 1. Project Overview

This week uses a local large language model (LLM) to summarize the PCAP findings from Weeks 2 and 3,
and to draft investigation notes and IOC write-ups. Every model output is checked by hand against the
Week 2 and Week 3 reports, `iocs.csv` and the Zeek/Suricata logs. The model is a helper. It does not
decide anything on its own.

Twelve runs were completed on 2026-11-28. The first four (IOC extraction, MITRE mapping, executive
summary, recommendations) were run by hand; a second batch of eight (per-sample summary, alert triage,
IOC re-run, IOC note, C2 assessment, exfiltration assessment, limitations check, rule explanation) ran
from a script with fixed settings. 162 claims were checked: 131 correct, 22 partly correct, 9 wrong, with no IP, domain or hash invented. The full check is in `validation/validation-table.md`.

## 2. Inputs

The model never sees raw PCAPs. It gets text only.

| Input | Location |
|---|---|
| Week 2 protocol analysis, alert review, behavioral context | `DEPI-Week2-final/Week2/reports/` |
| IOC list | `DEPI-Week2-final/Week2/reports/iocs.csv` |
| Week 3 reports (scan, C2/exfiltration, MITRE, detection logic) | `Week3/reports/` |
| Zeek and Suricata logs | `DEPI-Week2-final/Week2/logs/`, `Week3/logs/suricata/` |

Samples covered: AgentTesla (FTP exfiltration), VIP Recovery (SMTP exfiltration), TA577 / Pikabot
(download and suspected C2), and the lab Nmap scan.

## 3. Tools and Environment

- Ollama running locally, model `qwen3.5:9b`. The exact tag and version were not recorded with
  `ollama list` / `ollama --version` before the runs; they are a known gap and the model tag cannot be recovered for those runs.
- Host: Windows laptop, 32 GB RAM, PowerShell.
- Prompts and outputs are stored as plain markdown so each run can be reproduced.
- Settings used: not recorded for the first four runs (temperature, context size, seed). They were
  driven by hand, so a rerun is not guaranteed to be identical. The batch 2 runs used temperature 0,
  seed 42, context 16384 (`logs/run-log-batch2.csv`). This is a reproducibility gap and
  is stated in the final report's limitations.

## 4. Method

1. Pick a prompt from `prompts/prompt-library.md`.
2. Paste only the listed input files or excerpts.
3. Save the raw output in `ai-outputs/` without editing.
4. Check the output against the source and record the result in `validation/validation-table.md`
   (correct, partly, wrong, or invented).
5. Use only validated statements in `reports/final-report.md`.

## 5. Repository Structure

- `prompts/prompt-library.md`: each prompt, its input and its output, with run status.
- `ai-outputs/`: raw model outputs, one file per run, model text unchanged (a title and a short header were added) (`task1`-`task4` and `P1`-`P11`).
- `validation/validation-table.md`: claim-by-claim check of the model output.
- `validation/external-review-notes.md`: independent AI review of the report, with what was applied and the decision on each remaining point.
- `reports/final-report.md`: final SOC report.
- `root-README-row.md`: the row for Week 4 in the main repository README table (kept here so no other week's files are edited).
- `logs/run-notes.md`: model, prompts, date and what happened on each run.
- `logs/run-log-batch2.csv`: settings and run time in seconds for each batch 2 run.

## 6. Deliverables

- LLM summaries of the PCAP findings.
- Prompt library for investigation and IOC writing.
- Manual validation of the model output.
- Final SOC report: executive summary, findings, IOC table, MITRE mapping, recommendations,
  limitations.

## 7. Key Facts the Model Output Is Checked Against

- Nmap lab scan: 1,069 SYN-without-ACK packets from 192.168.111.1 to 192.168.111.132 in 2,630
  packets, 20 FIN+SYN+PSH+URG probes (5 source ports, 1 original + 3 retransmissions each), open
  ports 22 and 80. Scan style `-sS -sV -O`.
- Pikabot: `TD.zip` (85,834 bytes, SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a`),
  126 TLS connections to 207.246.99.159:443 (`masterunis.net`) in 277 s, 21 non-standard-port
  destinations, 52 JA3 alerts (51 of them to those destinations). Suspected C2, medium confidence.
  Cobalt Strike not confirmed.
- AgentTesla: FTP `STOR` to 93.89.225.40, `226 Transfer complete`, 883 bytes, clear text.
- VIP Recovery: SMTP `DATA` twice to 208.91.198.143:587, sessions of 1,562 B and 100,267 B, no
  STARTTLS.
- Suricata six-rule replay: 0 alerts on the 7 baseline PCAPs (871 packets). Baseline size is not reconciled. Week 3 records 7 PCAPs with 871 packets; the Week 2 addendum quotes a Week 1 baseline of 279,111 packets over 33 min 51 s. The sources do not say which capture each figure describes. This is a documented limitation: the figures sit in Week 2 and Week 3 files, which are outside this folder and unchanged.
- Week 1 baseline: normal uploads reach 3.48 MB, so upload volume alone is a poor indicator.

## 8. Safety Notes and Limitations

- PCAPs were analyzed offline. No malware was executed.
- The model runs locally. No finding data is sent to an online service.
- Credentials found in the PCAPs stay redacted in everything the model sees.
- A 9B local model can invent IPs, domains, hashes and numbers. In all twelve runs it invented none,
  but it did mistype a command line, mis-date a VirusTotal check and over-generalise a "lab
  simulation" label to real malware captures. Nothing from it is used before manual validation.
- The model cannot see packets. It only restates what the reports say.
- Metadata-based findings about encrypted traffic are assessments, not confirmed attribution.
- Rules are tuned on three malware samples and one baseline host, so they do not generalise on their
  own.
