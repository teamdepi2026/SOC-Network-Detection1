# Week 4 - Task 4: Recommendations (Prompt P9)

_Raw model output, saved unedited. Run on 2026-11-28 with prompt P9 from `../prompts/prompt-library.md`; the claim-by-claim check is in `../validation/validation-table.md`._

1. Tune Suricata SID 3000001 to track distinct destination ports instead of counting total SYN packets, as a single host connecting rapidly to one port will currently trigger the alert while a slow scan evades it.
2. Expand coverage for OS fingerprinting tools beyond rule SID 3000006 by creating rules that detect other illegal flag combinations and legal-flagged probes used for OS detection, as SID 3000006 only catches FIN+SYN+PSH+URG.
3. Block IP 208[.]91[.]198[.]143 immediately to prevent continued SMTP-based exfiltration via VIP Recovery, but verify the ownership of domain us2[.]smtp[.]mailhostbox[.]com before blocking it globally as it may be a compromised legitimate server.
4. Block IP 93[.]89[.]225[.]40 and SHA256 hash 83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a to stop AgentTesla FTP uploads, but be aware that blocking the domain ftp[.]gizemetiket[.]com[.]tr may break legitimate access if it is not fully associated with the threat.
5. Monitor TLS connections from victim 10[.]0[.]0[.]101 for self-signed certificates with no SNI and random-looking Common Names (CN) on non-standard ports, as these are indicative of Pikabot C2 activity even though they do not match a specific JA3 hash.

## Things I am unsure about
- The report mentions that `logs/suricata/nmap-scan-fast.log` came from an earlier four-rule run and the current log should be refreshed; the text does not include the refreshed log content or confirm if the new replay was successful.
- The text states that VirusTotal was checked on 2026-11-23; this date is in the future relative to the provided hash analysis context, creating uncertainty about the validity of the timestamp or if this is a typo in the source text.
- The report mentions `DEPI-Week2-final/Week2/reports/iocs.csv` as the location for the IOC list, but only the IOCs CSV text is provided without confirming if that exact file path matches the actual filesystem or if the content provided is a copy.
