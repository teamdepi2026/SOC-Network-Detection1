# Week 4 - Independent Review Notes

Two independent AI reviewers were given the same review pack: the final report, the validation table, all raw
model outputs and the source material (Week 2 and Week 3 reports, `iocs.csv`, rules, detection logic). They were
told to use only the pack as ground truth. Every finding below was checked against the repository files before
any change was made. A finding was applied only if the source files confirm it.

This file records both reviews: Claude (Sonnet 5.5) with the full pack, and ChatGPT (free plan) with a reduced pack
(the final report plus three source files, because the full pack would not send).

## Applied (confirmed against the sources)

| Finding | Source check | Change made |
|---|---|---|
| The report said the Python detector raised no alerts on the baseline | `4-detection-logic.md` section 4: `detect.py` on the baseline is "Not recorded yet" | Executive summary and recommendation 2 reworded; baseline status stated in 3.5 |
| `1,018 resets` was recorded as "omitted by the model" | It appears in the raw output of `task2-mitre.md`; no source supports it | Claim 11 is now Wrong; batch 1 is 25 / 5 / 4; all runs 131 / 23 / 8 |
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

## Open (not applied; needs a decision or a source check)

| Finding | Reason it is open |
|---|---|
| Baseline size: 871 packets (Week 3) versus 279,111 packets (Week 2 addendum) | The sources do not say which capture each figure describes; noted in section 7 as not reconciled |
| Claim 28 (`SID 3000006 only catches FIN+SYN+PSH+URG`) may be Wrong rather than Partly | Judgement call; it stays Partly because the advice itself is sound |
| IOC values are not defanged in the report | Deliberate, stated in section 4 so values copy cleanly; the CSV is defanged |
| Technique choice for FTP exfiltration (T1048.003 versus T1041) | Outside knowledge only; not in the pack sources |
| Suricata `threshold` cannot count distinct ports | Outside knowledge only; recommendation 4 keeps its wording |
| Wireshark and Zeek versions, source port 38152 | Not in the pack; they come from the Week 2 and Week 3 README files and are left as they are |
| Redaction audit across the repository | Not started |
| Per-rule true and false positive table, hold-out test | Not done; listed as a limitation |

## Status

- Claude review: received and checked on 2026-11-28.
- ChatGPT review: received on a reduced pack and checked on 2026-11-28 (section above).
