# Week 4 - Independent Review Notes

Two independent AI reviewers were given the same review pack: the final report, the validation table, all raw
model outputs and the source material (Week 2 and Week 3 reports, `iocs.csv`, rules, detection logic). They were
told to use only the pack as ground truth. Every finding below was checked against the repository files before
any change was made. A finding was applied only if the source files confirm it.

This file records both reviews: Claude with the full pack, and ChatGPT with a reduced pack
(the final report plus three source files, because the full pack would not send).

## Applied (confirmed against the sources)

| Finding | Source check | Change made |
|---|---|---|
| The report said the Python detector raised no alerts on the baseline | `4-detection-logic.md` section 4: `detect.py` on the baseline is "Not recorded yet" | Executive summary and recommendation 2 reworded; baseline status stated in 3.5 |
| `1,018 resets` was recorded as "omitted by the model" | It appears in the raw output of `task2-mitre.md`; no source supports it | Claim 11 is now Wrong; batch 1 was 25 / 5 / 4; all runs 131 / 23 / 8 (later changed again, see claim 28 below) |
| Port 990 and port 80 are not in the sources but were rated Correct | Notes in claims 37 and 149 say so | Claim 149 changed to Partly; "no port was made up" reworded |
| 96.7 s was shown as if it covered both SMTP sessions | `iocs.csv`: session 1 took 3.4 s, session 2 took 96.7 s | Section 3.4 corrected |
| DGA and web shell "not observed" lost their scope | `2-c2-exfiltration-analysis.md`: checked in the Pikabot capture only | Scope added in 3.2 |
| "The C2" and the JA3 "false positive" were stated more firmly than the source | Week 3 report 2, 2.2 and 2.4 | Reworded to "suspected C2" and "treated as a false positive, ownership not verified" |
| Recommendation 6 said upload size should not be used at all | `4-detection-logic.md` section 1 says "do not use upload volume alone" | Reworded to "do not rely on upload size alone" |
| The strongest anomaly (about 4.3 MB downloaded from `149.28.100.66:5243`) was missing | `protocol-analysis.md` 3.4 | Added to 3.2 |
| `detect.py` results were missing | `4-detection-logic.md` section 4 | Added under 3.5 |
| Drafting residue in the validation table | The first-draft note about the IOC count | Removed |
| "Unedited" outputs have a title and header added | Raw files carry added lines | Wording changed to "model text unchanged, title and header added" |
| Jargon without explanation | n/a | Glossary added to the final report |
| Recommendation 5 did not ask to verify the FTP host | `iocs.csv` notes ask for verification of owners | Verification step added |

## ChatGPT review (reduced pack)

ChatGPT saw only the final report and three sources (C2 analysis, detection logic, rules). Most of its 27 "unsupported"
findings therefore mean "not in the reduced pack" (Nmap details, IOC rows, validation counts, versions) and are not
errors; those values are checked against the repository files elsewhere in this review. Findings that held up:

| Finding | Source check | Change made |
|---|---|---|
| "wpad" alone omits the queried name | `2-c2-exfiltration-analysis.md`: `wpad.sneakytree.farm`, answered by the internal DNS server | Full name added in 3.2 |
| Web shell check omits the request composition | Same file: 3 requests to `41.185.8.61` and 24 SSDP `M-SEARCH` | Added in 3.2 |
| Screenshot-derived details lose their caveat | Same file marks them "(from screenshot)" | Caveat added to the report header |
| Headings call the transfers "exfiltration" without a qualifier | Contents were not reviewed | Headings 3.3 and 3.4 now say "content not reviewed" |
| "Abuse-report case first" is unclear jargon | n/a | Reworded in recommendation 5 |
| "Will not generalise" is too absolute | Source says tuning is needed | Reworded in section 7 |

Findings checked and not applied:

| Finding | Reason |
|---|---|
| IP `154.211.12.126` and port 2967 are not linked in the sources | Wrong: `iocs.csv` row for that IP lists port 2967 |
| The 2.15 MB responses are not supported | They are in `protocol-analysis.md` 3.4 (not in the reduced pack) |
| MITRE mapping has no rationale, no confidence rubric, no evidence index | Reasonable suggestions, not done; listed as a possible follow-up |
| Per-section evidence references, rule coverage matrix, prioritised recommendations | Possible follow-up; not done |

## Remaining review points: decisions and documented limitations

Each remaining point is either applied or recorded as a documented limitation with its reason. Nothing outside the `Week4/` folder was changed.

| Finding | Decision |
|---|---|
| Baseline size: 871 packets (Week 3) versus 279,111 packets (Week 2 addendum) | Baseline size is not reconciled. Week 3 records 7 PCAPs with 871 packets; the Week 2 addendum quotes a Week 1 baseline of 279,111 packets over 33 min 51 s. The sources do not say which capture each figure describes. This is a documented limitation: the figures sit in Week 2 and Week 3 files, which are outside this folder and unchanged. Wording is identical in the README (section 7) and the report (section 7). |
| Claim 28 (`SID 3000006 only catches FIN+SYN+PSH+URG`) Partly or Wrong | Changed to Wrong. `lab-rules.rules` uses `flags:SF+`, which matches any SYN+FIN packet, so "only" misstates the rule. Batch 1 is now 25 / 4 / 5 and all twelve runs are 131 / 22 / 9 (README, report and validation table updated together). |
| IOC values not defanged in the report | Kept on purpose, stated in section 4 so values copy cleanly. The CSV and Week 3 tables are defanged. |
| FTP exfiltration technique: T1048.003 versus T1041 | Kept T1048.003 (Exfiltration Over Alternative Protocol, unencrypted non-C2). No C2 channel was shown for AgentTesla, so T1041 (over the C2 channel) is not supported. This rests on ATT&CK knowledge, not on a repository source; it is the analyst's mapping. |
| Suricata `threshold` cannot count distinct ports | Recommendation 4 already offers two options (count distinct ports, or add a port condition). Not tested; Week 3 rules are not edited here. |
| Wireshark and Zeek versions, source port 38152 | Left as is. They come from the Week 2 and Week 3 README files and reports, which this change does not edit. |
| Redaction audit | Done for `Week4/`: no e-mail addresses, passwords, tokens or personal paths in the report, validation table, README, prompts or logs. The user part of the AgentTesla file name is masked in the report. Other weeks were not audited. |
| Per-rule true and false positive table | Added as section 3.6 of the report (rule coverage matrix) using only recorded results. |
| Hold-out test | Not possible without new captures. Stays a stated limitation in section 7. |
| Evidence index, MITRE rationale, prioritised recommendations | The report keeps its per-finding source references. A priority order was not added because ranking is a judgement the sources do not support. MITRE rows are the analyst's mapping and are labelled as such in this note. |
| First four runs: temperature, context and seed not recorded | Documented limitation: cannot be recovered. Stated in the README and report section 8. |

## Status

- Claude review: received and checked on 2026-11-28.
- ChatGPT review: received on a reduced pack and checked on 2026-11-28 (section above).
