# Week 4 – Run Notes

Model: `qwen3.5:9b` via Ollama, local, on the Windows laptop (PowerShell).
Date of all four runs: 2026-11-28.
Settings: not recorded (temperature, context size, seed, exact model tag). Known gap.
Method: the listed source text was pasted into the model by hand; each answer was saved to a text
file and copied here unchanged.

| Run | Prompt | Input pasted | Output file | Status |
|---|---|---|---|---|
| Task 1 | P4 IOC extraction | `DEPI-Week2-final/Week2/reports/iocs.csv` | `ai-outputs/task1-ioc-table.md` | Run, validated |
| Task 2 | P8 MITRE mapping | Week 3 evidence summary / MITRE table | `ai-outputs/task2-mitre.md` | Run, validated |
| Task 3 | P2 Executive summary | Week 2 and Week 3 key findings | `ai-outputs/task3-exec-summary.md` | Run, validated |
| Task 4 | P9 Recommendations | Validated findings | `ai-outputs/task4-recommendations.md` | Run, validated |

## What happened

- Task 1 returned 8 of the 30 IOC rows, all correct. Complete and faithful for what it returned, but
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

Totals: 34 claims, 26 correct, 5 partly correct, 3 wrong, 0 invented. Details in
`../validation/validation-table.md`.

## Operational note

The first attempt ran the prompts in a PowerShell window that stayed open after the output was
written. A second window was opened and the run repeated; the outputs here are from the completed
runs. Nothing in the outputs depends on that.
