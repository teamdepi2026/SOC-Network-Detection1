# Week 4 – Prompt Library

Model: `qwen3.5:9b` (Ollama, local). Rules for every prompt: use only the supplied text, say "not in
the data" instead of guessing, keep IPs and domains exactly as written.

Status values: Not run / Run / Validated. Validation results go in `../validation/validation-table.md`.

Common system prompt (paste first):

```
You are a SOC analyst assistant. Use only the text I give you. Do not add IPs, domains, hashes, ports or numbers that are not in it. If something is missing, write "not in the data". Mark each claim as confirmed, suspected, or not observed.
```

---

## P1. Per-sample summary
- Input: `Week2/reports/protocol-analysis.md` and `alert-review.md` for one sample.
- Prompt: `Summarize this sample in 8 lines: what happened, hosts, ports, protocol, evidence, confidence.`
- Output: `ai-outputs/P1-summary.md`
- Status: Run, validated (batch 2). 6 of 8 claims correct, 2 partly. It gave one combined summary, not
  one per sample, and gave "encrypted traffic" as the reason for suspected C2. Add: "one summary per
  sample, 8 lines each".

## P2. Executive summary
- Input: Week 2 README key findings and Week 3 README key findings.
- Prompt: `Write a 5-sentence executive summary for a non-technical manager. No jargon. State what is confirmed and what is only suspected.`
- Output: `ai-outputs/task3-exec-summary.md`
- Status: Run, validated. Result: usable after correction. It labelled all traffic "lab simulations";
  only the Nmap capture is a simulation. It also omitted the Pikabot C2 finding. Add "one sentence on
  the C2 result" and "the malware captures are real malware traffic, analysed offline" to the prompt.

## P3. Alert triage
- Input: `alert-review.md`.
- Prompt: `Classify each Suricata alert as true positive, informational, or needs investigation. Give one reason each, taken from the text.`
- Output: `ai-outputs/P3-alert-triage.md`
- Status: Run, validated (batch 2). All 20 alert classes match `alert-review.md`; 5 extra rows are not
  alerts (20 correct, 5 partly). Add: "alerts only; do not add rows for anything else".

## P4. IOC extraction
- Input: `iocs.csv`.
- Prompt: `Return a table: type, value, sample, confidence. Copy values exactly. Do not add rows.`
- Output: `ai-outputs/task1-ioc-table.md`
- Status: Run, validated. 8 of 41 rows returned, all correct. Re-run as P4b with "every row, one row per
  line": all 41 rows returned, all correct (`ai-outputs/P4b-ioc-table-full.md`).

## P5. IOC write-up
- Input: one row of `iocs.csv` plus its evidence.
- Prompt: `Write a 3-line IOC note: what it is, why it matters, how it was seen. Keep the confidence from the CSV.`
- Output: `ai-outputs/P5-ioc-note-row1.md`
- Status: Run, validated (batch 2), first CSV row only. 1 of 3 claims correct, 2 partly ("attack
  campaign" and "confirmed as T1048.003" are stronger than the CSV). Add: "do not add words that are not
  in the row".

## P6. C2 assessment
- Input: `Week3/reports/2-c2-exfiltration-analysis.md` section 2.
- Prompt: `Is this C2? Give the evidence for and against, and a confidence level. Do not claim Cobalt Strike unless the text confirms it.`
- Output: `ai-outputs/P6-c2-assessment.md`
- Status: Run, validated (batch 2). 13 of 16 claims correct, 2 partly, 1 wrong: it labelled
  `207.246.99.159` "Confirmed" C2 where the report says suspected. Add: "keep 'suspected' unless the text
  says 'confirmed'".

## P7. Exfiltration assessment
- Input: `Week3/reports/2-c2-exfiltration-analysis.md` section 4.
- Prompt: `For each exfiltration case give protocol, destination, bytes, encrypted or not, and what is not proven.`
- Output: `ai-outputs/P7-exfil-assessment.md`
- Status: Run, validated (batch 2). 12 of 12 claims correct. Protocol, destination, bytes (two SMTP
  sessions listed separately), encryption and what is not proven all match the report.

## P8. MITRE ATT&CK mapping
- Input: evidence summary from Week 3 report 2 (no mapping table).
- Prompt: `Map the evidence to MITRE ATT&CK techniques with IDs. Give the evidence for each. Say which are not evidenced.`
- Output: `ai-outputs/task2-mitre.md`
- Status: Run, validated. 10 of 12 correct. It mistyped the Nmap flags (`-sS -V -O`) and gave one byte
  figure for two SMTP sessions. Ask for "one row per session, with its own byte count".

## P9. Recommendations
- Input: validated findings only.
- Prompt: `Give 6 prioritized recommendations for a SOC: detection, blocking, logging, and follow-up. Link each to a finding.`
- Output: `ai-outputs/task4-recommendations.md`
- Status: Run, validated. 4 of 8 claims correct, 3 partly, 1 wrong. It wrote "block immediately" for a
  shared mail host and claimed some destinations matched no JA3 hash when they did. Add: "where the
  source asks for verification before blocking, keep that wording".

## P10. Limitations check
- Input: draft final report.
- Prompt: `List claims in this report that are stronger than the evidence supports. Quote each and suggest softer wording.`
- Output: `ai-outputs/P10-limitations.md`
- Status: Run, validated (batch 2). 0 of 6 correct, 4 partly, 2 wrong. Quotes are real, but two
  objections argue against wording the report does not use. One useful catch: DGA and web shell were
  checked only on the Pikabot PCAP. Needs a human check on every item.

## P11 (extra). Detection rule explanation
- Input: `Week3/detection/lab-rules.rules` and `4-detection-logic.md`.
- Prompt: `Explain each rule in one sentence and list what it would miss.`
- Output: `ai-outputs/P11-rules.md`
- Status: Run, validated (batch 2). 14 of 17 claims correct, 2 partly, 1 wrong: it read `threshold:
  type limit` as a blind spot for slow probes. Add: "do not infer misses from threshold options".

Note: the starter pack has its own 10 prompts. Replace or merge these with them as needed, and keep
the same input/output fields.
