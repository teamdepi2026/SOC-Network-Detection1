# Week 4 - P11: Detection Rule Explanation

_Raw model output, saved unedited. Run on 2026-11-28 with P11 Detection rule explanation from `../prompts/prompt-library.md` (temperature 0, seed 42, context 16384; see `../logs/run-log-batch2.csv`). The claim-by-claim check is in `../validation/validation-table.md`._

### Rule Explanations and Missed Scenarios

**Rule SID 3000001 (LAB Possible TCP SYN scan)**
*   **Explanation:** This rule triggers an alert when a single source IP sends 100 SYN packets within a 10-second window to any destination in the home network.
*   **What it would miss:** It misses scans targeting fewer than 100 ports (or SYNs) within the 10-second window, and it incorrectly triggers on legitimate hosts that send many connections to a single port rather than scanning multiple ports.

**Rule SID 3000002 (LAB Outbound FTP upload)**
*   **Explanation:** This rule detects outbound FTP `STOR` commands sent from the internal network to external servers over clear-text TCP port 21.
*   **What it would miss:** It misses uploads occurring over encrypted connections (e.g., FTPS on port 990), uploads using different methods like `STOU` or `APPE`, and any traffic not explicitly containing the string "STOR".

**Rule SID 3000003 (LAB Outbound SMTP DATA)**
*   **Explanation:** This rule alerts on outbound SMTP sessions on ports 25 or 587 that contain the text "DATA" followed by a carriage return and line feed.
*   **What it would miss:** It misses exfiltration attempts over implicit TLS port 465, traffic on non-standard SMTP ports, and data transfers where the specific byte sequence `0d 0a` is not immediately present after the word "DATA".

**Rule SID 3000004 (LAB Pikabot polling JA3)**
*   **Explanation:** This rule fires whenever a TLS handshake presents the specific JA3 hash `37f463bf4616ecd445d4a1937da06e19` to any external IP address.
*   **What it would miss:** It misses traffic from clients that have updated their TLS libraries (changing the JA3 hash), connections to new C2 infrastructure using a different JA3 signature, and legitimate traffic that coincidentally shares this hash.

**Rule SID 3000005 (LAB Pikabot JA3 to known C2)**
*   **Explanation:** This rule restricts the detection of the specific JA3 hash `37f463bf4616ecd445d4a1937da06e19` to only traffic destined for the IP address `207.246.99.159`.
*   **What it would miss:** It misses any communication from the malicious client to a new or different C2 server, effectively limiting detection to this single known indicator of compromise (IOC).

**Rule SID 3000006 (LAB TCP SYN+FIN illegal flag combo)**
*   **Explanation:** This rule detects OS fingerprinting probes that send packets with both the SYN and FIN flags set simultaneously (`flags:SF+`) targeting the internal network.
*   **What it would miss:** It misses other types of OS fingerprinting tools that do not use the specific SYN+FIN combination, scans conducted at a rate slower than one alert per source per minute (due to the threshold limit), and probes directed at external networks rather than `$HOME_NET`.

---

### General Limitations Observed in Data
*   **Upload Volume:** Rules relying solely on upload volume would miss the AgentTesla sample (883 B) and VIP session (100 KB) because they are below the 1 MB threshold or do not meet the "5x bytes in" ratio.
*   **Regular Intervals:** A rule based only on low coefficient of variation (CV) would miss the Pikabot polling (CV 0.61), while a rule based only on regular intervals might trigger on benign periodic traffic like connections to Microsoft hosts.
*   **Context Missing:** Rules fail to detect threats if they occur on standard ports with valid SNI/certificates, or if the destination is in an allow-listed set of IPs.
*   **Zeek Log Dependency:** The `detect.py` logic depends entirely on the quality of Zeek logs (conn, ssl, ftp, smtp) and cannot judge encrypted channels without metadata.
*   **Baseline Evidence:** The baseline PCAPs (7 files, 871 packets) generated zero alerts, providing weak evidence regarding false positive rates for a real-world network.
