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
- Uploaded file name: `PW_david.miller-DESKTOP-WE9H2FM_2025_01_31_20_24_25.html` (883 bytes, `text/plain`). The `PW_` prefix suggests a stolen-password report; this is inferred from the name only because the content is not available in the logs.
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
- Both messages used the same address (`director@igakuin.com`) as sender and recipient.
- Zeek recorded `tls = F` for both SMTP sessions: no STARTTLS was used on port 587, so the session, including authentication, crossed the network in clear text.
- Ten HTTP requests to `checkip.dyndns.org` used an outdated user-agent (`MSIE 6.0 ... .NET CLR1.0.3705`), which is unusual for a modern Windows host.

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

### 3.3 TA577 / Pikabot (sample described as including Cobalt Strike)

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

**HTTP delivery stage (`41.185.8.61`):**
- `GET /w0ks/?92444881` and `GET /w0ks//?YO=1702920835` on `tsdandassociates.co.sz` over plain HTTP.
- The second request returned `application/zip` (`TD.zip`, 85,834 bytes). SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a` was computed from the reassembled stream; the file was never opened or executed.
- This happened about 34 seconds before the first request to `shakyastatuestrade.com`.

See section 3.4 for the timing analysis of the `207.246.99.159` connections.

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

The combination of repeated suspicious TLS fingerprint matches, unusual external communication, DNS activity, and the capture's public Pikabot description makes this capture highly suspicious.

However, the JA3 signature alone cannot establish a specific malware family. Encrypted TLS payloads also limit the ability to confirm the exact contents of the communication.

---

### 3.4 Anomaly Analysis (Pikabot capture)

**High-frequency repeated TLS sessions to `masterunis.net` (`207.246.99.159:443`)**

| Metric | Value |
|---|---|
| Connection records | 126 (125 TLS sessions, all with SNI `masterunis.net`) |
| Time span | about 277 seconds (18:58:07 to 19:02:43 UTC) |
| Connections per minute | 24, 28, 29, 27, 18 |
| Gap between connections | median 2.1 s, mean 2.2 s, std. dev. 1.4 s, min 0.01 s, max 4.9 s |

Interpretation:
- The host opened a new TLS session roughly every 2 seconds for almost 5 minutes, always to the same destination and SNI.
- The gaps are irregular (std. dev. 1.4 s), so this is high-frequency repeated connection activity, not a fixed-interval beacon. Fixed intervals alone are not proof of C2, and irregular ones do not rule it out.
- Week 1 baseline periodic traffic (Microsoft/Azure telemetry) involved a few connections per destination, not about 27 per minute to one unknown domain. That is why this pattern is flagged here and the baseline telemetry is not.
- Encrypted payloads prevent confirming what was exchanged, so this remains suspicious, not confirmed C2.

**Unusual destination ports**

The 52 JA3 alerts reached 22 different external `IP:port` pairs. Apart from `207.246.99.159:443`, all of them use non-standard ports (for example 5243, 2223, 13724, 2967, 13782, 1194, 5938, 2083), spread across many hosting-provider addresses. Each is listed in `iocs.csv`. Many unrelated servers contacted on odd TLS ports with the same client fingerprint is the pattern expected from malware, not from a browser.

**Large transfers**

| Destination | Connections | Bytes sent | Bytes received |
|---|---|---|---|
| `149.28.100.66:5243` | 8 | about 8.8 KB | about 4.3 MB (two sessions of about 2.15 MB each) |
| `207.246.99.159:443` | 126 | about 131 KB | about 1.6 MB |
| `143.95.249.177:443` | 1 | 452 B | about 1.6 MB |

The two identical ~2.15 MB responses from `149.28.100.66:5243` are a download from a non-standard port and are the strongest anomaly in the capture. The AgentTesla and VIP Recovery captures show uploads instead (FTP 883 bytes; two SMTP sessions, one of about 100 KB).

**DNS tunneling check**

No DNS tunneling indicators were found: the Pikabot capture has 36 `A` queries and 4 NetBIOS-style queries, no `TXT` or `NULL` records, and the longest name is 32 characters (`mobile.events.data.microsoft.com`, plus the internal domain-controller name `win-bqhvfr3mvsa.sneakytree.farm`). The other two captures contain only 2 and 4 DNS queries.

**SMB check**

Internal SMB to `10.0.0.10` showed 1 DISK and 12 PIPE tree connects and file reads of Group Policy files (`gpt.ini`, `GptTmpl.inf`, `Registry.pol` under `sneakytree.farm\Policies`). This matches normal domain Group Policy refresh; no administrative-share access (`ADMIN$`, `C$`) or lateral-movement file transfer was seen.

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
| TA577 / Pikabot | HTTP zip download, about 2-second repeated TLS sessions, 22 odd-port JA3 destinations, 4.3 MB download from `149.28.100.66:5243` | Suspicious; family attribution unconfirmed |

## 6. Limitations

- TLS encryption prevented direct inspection of encrypted application payloads.
- Signature matches are indicators and require contextual validation.
- Suricata alerts with `action: allowed` were detected but not necessarily blocked.
- SMTP queue acceptance does not confirm final email delivery.
- Connection duration must not be confused with beaconing interval.
- `TD.zip` was hashed from the PCAP only; its contents were not analysed.
- Credentials were redacted from `ftp.log` and `eve.json`; the original PCAP still contains them in clear text.
- The analysis is limited to the supplied PCAP files and available Zeek and Suricata logs.

## 7. Conclusion

The analysis demonstrated how Zeek metadata and Suricata signatures can be combined to investigate suspicious network activity.

The first capture showed FTP-based data exfiltration associated with AgentTesla. The second showed SMTP-based exfiltration associated with VIP Recovery/Snake Keylogger. The third contained suspicious TLS communication and repeated JA3 fingerprint matches in a capture whose public description mentions Pikabot and Cobalt Strike (Cobalt Strike was not confirmed in the traffic).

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
<!-- week2-fixes-2 -->
## Review addendum 2: remaining checks (Pikabot)
**TLS downgrade (SID 2071343).** The server `104[.]21[.]80[.]1:443` (`reallyfreegeoip[.]org`, Cloudflare range) answered the victim with a TLS 1.1 or lower request. This is part of the IP-lookup behavior, not independent evidence of compromise.
**Not observed in the selected samples:** Nmap scanning, DGA and web shell traffic (planned for Week 3 from other sources).
