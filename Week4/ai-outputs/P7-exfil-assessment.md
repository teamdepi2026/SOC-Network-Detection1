# Week 4 - P7: Exfiltration Assessment

_Raw model output, saved unedited. Run on 2026-11-28 with P7 Exfiltration assessment from `../prompts/prompt-library.md` (temperature 0, seed 42, context 16384; see `../logs/run-log-batch2.csv`). The claim-by-claim check is in `../validation/validation-table.md`._

Based strictly on the text provided, here is the analysis for each exfiltration case:

### Case 1: AgentTesla over FTP
*   **Protocol:** FTP (Confirmed)
*   **Destination:** 93[.]89[.]225[.]40:21 (Confirmed)
*   **Bytes:** 883 bytes (Confirmed)
*   **Encrypted or not:** Not encrypted / Clear text (Confirmed)
*   **What is not proven:** The specific content of the file was not reviewed (Confirmed); The user part of the filename is masked (Confirmed).

### Case 2: VIP Recovery over SMTP
*   **Protocol:** SMTP (Confirmed)
*   **Destination:** 208[.]91[.]198[.]143:587 (`us2[.]smtp[.]mailhostbox[.]com`) (Confirmed)
*   **Bytes:** 1,562 bytes and 100,267 bytes (Confirmed)
*   **Encrypted or not:** Not encrypted / Unencrypted (Confirmed)
*   **What is not proven:** Queue acceptance does not equal delivery (Confirmed); The specific content of the emails was not reviewed (not in the data).

### General Observations from Text
*   **Baseline Comparison:** Normal uploads to host 52[.]19[.]6[.]74 reached up to 3.48 MB (Confirmed).
*   **Detection Logic:** Detection must rely on protocol and context rather than volume thresholds (Confirmed).
