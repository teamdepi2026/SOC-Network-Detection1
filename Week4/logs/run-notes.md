# Week 4 – Run Notes

Model: `qwen3.5:9b` via Ollama, local, on the Windows laptop (PowerShell).
Date of all four runs: 2026-11-28.
Settings for these four runs: not recorded (temperature, context size, seed, exact model tag). Known gap.
Batch 2 (eight more runs, same day) recorded its settings; see the Batch 2 section below.
Method: the listed source text was pasted into the model by hand; each answer was saved to a text
file and copied here unchanged.

| Run | Prompt | Input pasted | Output file | Status |
|---|---|---|---|---|
| Task 1 | P4 IOC extraction | `DEPI-Week2-final/Week2/reports/iocs.csv` | `ai-outputs/task1-ioc-table.md` | Run, validated |
| Task 2 | P8 MITRE mapping | Week 3 evidence summary / MITRE table | `ai-outputs/task2-mitre.md` | Run, validated |
| Task 3 | P2 Executive summary | Week 2 and Week 3 key findings | `ai-outputs/task3-exec-summary.md` | Run, validated |
| Task 4 | P9 Recommendations | Validated findings | `ai-outputs/task4-recommendations.md` | Run, validated |

## What happened

- Task 1 returned 8 of the 41 IOC rows, all correct. Complete and faithful for what it returned, but
  it did not cover the whole CSV, so the final IOC table was rebuilt from `iocs.csv`.
- Task 2 reproduced the Week 3 MITRE table closely, with two slips: `-sS -V -O` for `-sS -sV -O`, and
  one byte figure (100,267 B) standing in for two SMTP sessions (1,562 B and 100,267 B). It dropped
  the "1,018 resets" figure and the "not observed" rows.
- Task 3 produced a usable summary but said all the traffic was "lab simulations". Only the Nmap
  capture is a simulation; the other three are public malware traffic captures. It also never
  mentioned the Pikabot C2 finding.
- Task 4 gave 5 recommendations plus 3 "unsure" notes. Two of the notes were right (stale Suricata
  log, IOC file path), one was wrong (it claimed the 2026-11-23 VirusTotal date was in the future).
  Two recommendations were sharper than the sources: "block immediately" for a shared mail host, and
  "they do not match a specific JA3 hash" for destinations that did match one.

Totals: 34 claims, 25 correct, 5 partly correct, 4 wrong, 0 invented. (An earlier version of this note said 26/5/3; the "1,018 resets" figure in the MITRE output is a wrong claim, not an omission.) Details in
`../validation/validation-table.md`.

## Operational note

The first attempt ran the prompts in a PowerShell window that stayed open after the output was
written. A second window was opened and the run repeated; the outputs here are from the completed
runs. Nothing in the outputs depends on that.

## Batch 2: the remaining prompts (2026-11-28, evening)

A script ran eight prompts on the same model with fixed settings and wrote one output file per run.

Settings: temperature 0, seed 42, context 16384, thinking off, model `qwen3.5:9b` via the Ollama HTTP API
(`localhost:11434`), same system prompt as the prompt library. Each input was pasted by the script from the
repository files. Run times and settings are in `run-log-batch2.csv`.

| Run | Prompt | Input | Output file | Seconds | Status |
|---|---|---|---|---|---|
| 5 | P1 per-sample summary | Week 2 protocol analysis + alert review | `ai-outputs/P1-summary.md` | 201 | Run, validated |
| 6 | P3 alert triage | Week 2 alert review | `ai-outputs/P3-alert-triage.md` | 344 | Run, validated |
| 7 | P4 re-run (every row) | `iocs.csv` (41 rows) | `ai-outputs/P4b-ioc-table-full.md` | 402 | Run, validated |
| 8 | P5 IOC note | first row of `iocs.csv` | `ai-outputs/P5-ioc-note-row1.md` | 22 | Run, validated |
| 9 | P6 C2 assessment | Week 3 report 2, section 2 | `ai-outputs/P6-c2-assessment.md` | 186 | Run, validated |
| 10 | P7 exfiltration assessment | Week 3 report 2, section 4 | `ai-outputs/P7-exfil-assessment.md` | 80 | Run, validated |
| 11 | P10 limitations check | final report | `ai-outputs/P10-limitations.md` | 422 | Run, validated |
| 12 | P11 rule explanation | `lab-rules.rules` + `4-detection-logic.md` | `ai-outputs/P11-rules.md` | 265 | Run, validated |

Total model time for the eight runs: 1,922 s (about 32 minutes). No manual investigation time was recorded in
Weeks 2 and 3, so no manual-versus-AI speed ratio is claimed.

## What happened in batch 2

- 128 claims checked: 106 correct, 18 partly correct, 4 wrong, no IP, domain or hash invented (details in
  `../validation/validation-table.md`).
- P4 re-run: the same prompt with "include every row, one row per line" returned all 41 rows, every one
  identical to `iocs.csv`. The first run's 8 of 41 was a prompt problem, not a model limit.
- The IOC count: the earlier text said 30 rows. `iocs.csv` has 41 data rows. The count is now fixed in the
  validation table, prompt library, run notes and final report.
- P7 and P6 were faithful to the Week 3 report. P6 turned "suspected C2" into "Confirmed" for one IP (wrong).
- P11 explained all six Suricata rules; one reading of `threshold: type limit` was wrong.
- P10 found one useful gap (DGA and web shell were checked only on the Pikabot PCAP) and raised two
  objections to wording the report does not contain.
- The prompts with the bare instruction ran as written; the wording changes that would improve each prompt
  are listed at the end of the validation table.
