# Week 2 – Protocol Analysis Report

## 1. Objective

The objective of this analysis is to inspect three network traffic captures using **Wireshark, Zeek, and Suricata** to identify suspicious communication patterns, protocol anomalies, and potential indicators of compromise (IOCs).

The analysis focuses on DNS, HTTP, FTP, SMTP, TLS, and internal network protocols. Findings are compared with the normal traffic behavior documented during Week 1.

## 2. Analysis Environment

| Tool | Purpose |
|---|---|
| Wireshark / TShark | Packet inspection and protocol analysis |
| Zeek | Network metadata and connection logging |
| Suricata | Signature-based alert detection |
| ET Open Rules | Threat detection signatures |

All PCAP analysis was performed offline. No malware executables were run.

## 3. PCAP Analysis

### 3.1 AgentTesla – FTP Data Exfiltration

**Capture:** `2025-01-31-AgentTesla-style-data-exifil-over-FTP.pcap`

**Observed evidence:**
- Internal host: `10.1.31.101`
- FTP server: `93.89.225.40`
- FTP control connection: TCP port `21`
- FTP data connection: TCP port `56246`
- DNS queries included `ftp.gizemetiket.com.tr` and `api.ipify.org`.
- An FTP `STOR` command was observed, indicating an upload operation.
- The FTP server returned `125` followed by `226 Transfer complete`.

**Zeek findings:**
- FTP activity was recorded in `ftp.log`.
- `files.log` recorded an FTP_DATA file observation.
- DNS and TLS metadata were available for further correlation.

**Suricata findings:**
- SID `2029927`: ET MALWARE AgentTesla Exfil via FTP.
- SID `2063399`: ET MALWARE Agent Tesla CnC Exfil via TCP.
- SID `2047702`: External IP lookup domain detected.

The two AgentTesla signatures are classified as true positive detections in this sample. The external IP lookup alert is informational and is not independently proof of malicious activity.

**Assessment:**

The FTP upload operation, together with the AgentTesla-specific Suricata alerts, provides strong evidence of an FTP-based data upload associated with AgentTesla activity.

Sensitive FTP authentication values observed in the capture are intentionally excluded from this report.

---

### 3.2 VIP Recovery – SMTP Data Exfiltration

**Capture:** `2025-01-31-VIP-Recovery-data-exfil-over-SMTP.pcap`

**Observed evidence:**
- Internal host: `10.1.31.101`
- SMTP server: `208.91.198.143`
- SMTP port: `587`
- Server banner: `us2.outbound.mailhostbox.com ESMTP Postfix`
- Two SMTP sessions were observed.
- Both sessions included authentication, `MAIL FROM`, `RCPT TO`, and `DATA` operations.
- The SMTP server accepted both messages into its queue.
- The message subject contained the infected computer name.

**Zeek findings:**
- Two SMTP sessions were recorded in `smtp.log`.
- HTTP logs showed repeated external IP lookup requests to `checkip.dyndns.org`.
- DNS activity included `reallyfreegeoip.org` and `api.telegram.org`.
- No extracted SMTP attachment or file was observed in the available `files.log` records.

**Suricata findings:**
- SID `2060048`: ET MALWARE Snake Keylogger Exfil via SMTP (VIP Recovery).
- External IP lookup alerts were also observed.
- Telegram-related alerts and TLS downgrade alerts were recorded.

The SMTP exfiltration signature is classified as a true positive detection of SMTP exfiltration activity, based on the matching SMTP behavior. Queue acceptance does not confirm final delivery. External IP lookup and Telegram-related alerts are treated as contextual observations, not independent proof of exfiltration.

**Assessment:**

The SMTP sessions and accepted message queue responses provide strong evidence of attempted email-based data exfiltration. Queue acceptance does not independently confirm final delivery.

---

### 3.3 TA577 / Pikabot – Cobalt Strike Activity

**Capture:** `2023-12-18-TA577-Pikabot-infection-with-Cobalt-Strike.pcap`

**Capture statistics:**
- Packets: `15,355`
- Capture duration: approximately `94 minutes`
- Internal host: `10.0.0.101`
- Main analysis tools: Zeek and Suricata

**Observed protocols:**

The capture contains TCP, TLS, DNS, HTTP, SMB/SMB2, LDAP, Kerberos, and DCE/RPC traffic.

Internal communication with `10.0.0.10` included DNS and Windows network services such as SMB, LDAP, and Kerberos.

**Suspicious external communication:**
- `149.28.100.66:5243`
- `207.246.99.159`
- `143.95.249.177`
- `41.185.8.61`

DNS and TLS metadata included suspicious domains such as:
- `masterunis.net`
- `shakyastatuestrade.com`
- `tsdandassociates.co.sz`

Repeated TLS connections to suspicious external destinations were observed. TLS encryption limits visibility into the application payload.

**Zeek findings:**
- Connection records were generated in `conn.log`.
- DNS requests and responses were recorded in `dns.log`.
- TLS metadata was available in `ssl.log`.
- SMB, LDAP, Kerberos, and DCE/RPC activity was also recorded.

A total of 126 connection records to `207.246.99.159` were identified during the initial investigation. This count represents connection records, not confirmed beacon intervals.

**Suricata findings:**

- SID `2028765`: ET JA3 Hash – [Abuse.ch] Possible Dridex.
  - 52 alert events were observed.
  - 52 unique flow IDs were identified. These represent distinct network flows, not 52 separate infections or independent attacks.
  - JA3 hash: `51c64c77e60f3980eea90869b68c58a8`
  - Rule metadata reports low confidence.
  - This is a suspicious TLS fingerprint match, not definitive proof of Dridex.

- SID `2400032`: ET DROP Spamhaus DROP Listed Traffic Inbound group 33.
  - Observed for traffic involving `154.211.12.126:2967`.
  - The alert action was `allowed`; therefore, the alert does not prove that the traffic was blocked.

- SID `2260002`: SURICATA Applayer Detect protocol only one direction.
  - Observed on internal SMB traffic.
  - This is a protocol-detection anomaly and is not independently evidence of malicious activity.

- SID `2221010`: SURICATA HTTP unable to match response to request.
  - This is a protocol-decoding issue and is not independently evidence of malicious activity.

**Assessment:**

The combination of repeated suspicious TLS fingerprint matches, unusual external communication, DNS activity, and the known Pikabot/Cobalt Strike context makes this capture highly suspicious.

However, the JA3 signature alone cannot establish a specific malware family. Encrypted TLS payloads also limit the ability to confirm the exact contents of the communication.

---

## 4. Comparison with Week 1 Baseline

The Week 1 baseline showed that normal traffic can include:

- Large CDN and video downloads.
- QUIC and encrypted TLS communication.
- Occasional large uploads.
- Periodic connections to Microsoft and Azure services.
- External IP lookup services.

Therefore, individual characteristics such as large transfers, periodic connections, or encrypted traffic should not automatically be classified as malicious.

The Week 2 findings were assessed using multiple indicators, including protocol behavior, destination information, repeated connections, and Suricata signatures.

## 5. Key Findings

| PCAP | Main Finding | Assessment |
|---|---|---|
| AgentTesla | FTP upload with AgentTesla-specific alerts | True positive |
| VIP Recovery | SMTP message submission with keylogger exfiltration alert | True positive |
| TA577 / Pikabot | Repeated suspicious TLS fingerprint matches and external communication | Suspicious; family attribution unconfirmed |

## 6. Limitations

- TLS encryption prevented direct inspection of encrypted application payloads.
- Signature matches are indicators and require contextual validation.
- Suricata alerts with `action: allowed` were detected but not necessarily blocked.
- SMTP queue acceptance does not confirm final email delivery.
- Connection duration must not be confused with beaconing interval.
- The analysis is limited to the supplied PCAP files and available Zeek and Suricata logs.

## 7. Conclusion

The analysis demonstrated how Zeek metadata and Suricata signatures can be combined to investigate suspicious network activity.

The first capture showed FTP-based data exfiltration associated with AgentTesla. The second showed SMTP-based exfiltration associated with VIP Recovery/Snake Keylogger. The third contained suspicious TLS communication and repeated JA3 fingerprint matches in a Pikabot/Cobalt Strike investigation context.

Combining protocol metadata, IDS alerts, and baseline comparison provides a stronger basis for SOC triage than relying on individual alerts alone.


<!-- week2-fixes -->
## Review addendum: Pikabot timeline, timing and baseline comparison

**Timeline (UTC, victim 10[.]0[.]0[.]101).**
| Time | Event |
|---|---|
| 17:33:54 | First victim connection |
| 17:33:58 | `TD.zip` downloaded from 41[.]185[.]8[.]61 (preceded by `GET /w0ks/?92444881` 200, 197 bytes) |
| 17:44:57 | First TLS flow to 149[.]28[.]100[.]66:5243, no SNI |
| 17:51:11 | Flow to 154[.]211[.]12[.]126:2967 (Spamhaus DROP listed) |
| 18:58:07 onward | 126 TLS connections to 207[.]246[.]99[.]159:443, 125 with SNI `masterunis[.]net` |

The `masterunis[.]net` activity starts about 84 minutes after the download; the first non-standard-port TLS flow starts about 11 minutes after it. The order is a timeline, not proof of causation.

**Connection timing (Zeek conn.log).** 126 connections to 207[.]246[.]99[.]159:443 in 277 s (mean 2.21 s, median 2.12 s, CV 0.61). This is high-frequency polling with jitter, not a fixed-interval beacon. 149[.]28[.]100[.]66:5243 shows 8 connections in bursts of 2-3 about 2 s apart, separated by irregular gaps of 12-40 minutes. Traffic to 10[.]0[.]0[.]10 (ports 53, 88, 135, 389, 445, 138) is ordinary Active Directory traffic and was not treated as suspicious.

**Assessment: suspected C2 activity, medium confidence.** Basis: a VirusTotal-flagged downloader delivered first, 21 destinations on non-standard ports with no SNI and self-signed random-looking certificates, a high-frequency TLS polling pattern, low-confidence JA3 matches and a Spamhaus-listed address. This is an analyst assessment from metadata only; the encrypted payload was not inspected and Cobalt Strike is not confirmed.

**Baseline comparison (Week 1, 33 min 51 s, 279,111 packets, checked 2026-11-23).** The Week 1 baseline contains no packet matching any of: the 25 Pikabot/AgentTesla IPs plus the SMTP server, ports 21/25/465/587/1194/2083/2221/2223/2224/2226/2967/5243/5631/5938/13720/13721/13724/13782/13786, the SNIs masterunis[.]net, shakyastatuestrade[.]com, tsdandassociates[.]co[.]sz, ftp[.]gizemetiket[.]com[.]tr and us2[.]smtp[.]mailhostbox[.]com, or the two Pikabot JA3 hashes (0 matches). Caveat: the baseline is one personal Windows host on a home network captured at night, and about half of its bytes are QUIC, so absence from it is a weak indicator.

**VIP Recovery and AgentTesla.** See the addendum in alert-review.md. Related context (IP lookup services and a Telegram-range connection) is in behavioral-context.md and is not treated as proof of exfiltration.
