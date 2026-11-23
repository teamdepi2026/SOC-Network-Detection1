# Week 2 – Suricata Alert Review

## 1. Objective

This report reviews Suricata alerts generated from three network traffic captures. Each alert is classified using available PCAP evidence, Zeek logs, and Suricata metadata.

Classification categories:
- True Positive: The alert is supported by evidence of suspicious or malicious activity.
- Informational: The observed activity occurred, but does not independently indicate an attack.
- Suspicious / Needs Investigation: The alert indicates potentially malicious behavior, but available evidence is insufficient for definitive attribution.

## 2. AgentTesla – FTP Exfiltration

**PCAP:** `2025-01-31-AgentTesla-style-data-exifil-over-FTP.pcap`

| SID | Alert | Classification | Evidence |
|---|---|---|---|
| 2063399 | Agent Tesla CnC Exfil via TCP | True Positive | Connection to FTP data endpoint 93.89.225.40:56246, consistent with the observed FTP transfer. |
| 2029927 | AgentTesla Exfil via FTP | True Positive | FTP STOR command and server response 226 Transfer complete. |
| 2047702 | External IP Lookup – ipify.org | Informational | DNS lookup for external IP discovery; not independently malicious. |

**Assessment:**

The FTP upload and AgentTesla-specific alerts provide strong evidence of FTP-based upload activity associated with AgentTesla.

Sensitive FTP credentials observed in the capture are intentionally excluded.

## 3. VIP Recovery – SMTP Exfiltration

**PCAP:** `2025-01-31-VIP-Recovery-data-exfil-over-SMTP.pcap`

| SID | Alert | Classification | Evidence |
|---|---|---|---|
| 2060048 | Snake Keylogger Exfil via SMTP | True Positive | SMTP sessions included authentication, message submission, and server queue acceptance. |
| 2043238 | External IP Lookup – DNS | Informational | DNS lookup for checkip.dyndns.org. |
| 2021378 | External IP Lookup – HTTP | Informational | Repeated HTTP requests to checkip.dyndns.org. |
| 2039190 | Keylogger Style External IP Check | Informational | Matches an external IP-checking behavior, but is not independent proof of a keylogger. |
| 2051430 | External IP Lookup – reallyfreegeoip.org DNS | Informational | DNS lookup observed. |
| 2051431 | External IP Lookup – reallyfreegeoip.org TLS SNI | Informational | TLS SNI observed. |
| 2033967 | Telegram API Domain in TLS SNI | Informational | Telegram domain observed in TLS metadata. |
| 2071628 | Telegram Domain in TLS SNI | Informational | Telegram domain observed in TLS metadata. |
| 2029322 | Telegram API Certificate Observed | Informational | Certificate observation only. |
| 2033966 | Telegram API Domain in DNS Lookup | Informational | Telegram DNS lookup observed. |
| 2071627 | Telegram Domain in DNS Lookup | Informational | Telegram DNS lookup observed. |
| 2071343 | TLS Downgrade to TLS 1.1 or Lower | Suspicious / Needs Investigation | Older TLS negotiation observed; not sufficient by itself to establish malicious activity. Destination: 104[.]21[.]80[.]1:443 (reallyfreegeoip[.]org, Cloudflare). |

**Repeated observations:**

SID 2021378 appeared multiple times because the host repeatedly requested external IP information. These events are recorded as repeated observations, not separate confirmed attacks.

**Assessment:**

The SMTP alert is supported by the observed SMTP activity. The server accepted two messages into its queue, but this does not confirm final email delivery.

Telegram-related activity was observed, but the available evidence does not prove Telegram was used for data exfiltration.

SMTP authentication values are intentionally excluded.

## 4. TA577 / Pikabot (sample described as including Cobalt Strike)

**PCAP:** `2023-12-18-TA577-Pikabot-infection-with-Cobalt-Strike.pcap`

| SID | Alert | Classification | Evidence |
|---|---|---|---|
| 2028765 | Possible Dridex – JA3 Hash | Suspicious / Needs Investigation | 52 alerts across 52 unique flow IDs. These represent distinct network flows, not 52 separate attacks or infections. Rule confidence is Low; the match does not prove Dridex attribution. |
| 2400032 | Spamhaus DROP Listed Traffic Inbound | True Positive – IP Reputation Match Only | Traffic involving 154.211.12.126 matched the listed-IP rule. This does not independently prove the full attack scenario. |
| 2031231 | ZeroSSL Certificate Observed | Informational | TLS certificate observation only. |
| 2260002 | Applayer Detect Protocol Only One Direction | Informational | Protocol visibility or decoding limitation on internal SMB traffic. |
| 2221010 | HTTP Unable to Match Response to Request | Informational | HTTP request/response correlation issue; not independently malicious. |

**JA3 details:**

- JA3 hash: `51c64c77e60f3980eea90869b68c58a8`
- Alert count: 52
- Unique flow IDs: 52
- Rule confidence: Low

The repeated JA3 matches across different external endpoints are suspicious and require contextual investigation. A JA3 match alone cannot establish a specific malware family.

**Important note:**

The Spamhaus rule contains the word DROP, but the corresponding Suricata event reported `action: allowed`. The event was only alerted on; in offline mode nothing is blocked.

**Assessment:**

The combination of suspicious TLS fingerprint matches, external communication, and the capture's public Pikabot description warrants investigation. Encrypted TLS traffic limits visibility into the actual application payload.

## 5. Summary

| PCAP | Main Detection | Final Assessment |
|---|---|---|
| AgentTesla | FTP exfiltration alerts | True Positive |
| VIP Recovery | SMTP exfiltration alert | True Positive |
| TA577 / Pikabot | Repeated JA3 matches and listed-IP alert | Suspicious activity requiring investigation |

## 6. Analyst Notes

- An alert is not automatically proof of a successful attack.
- Informational alerts should be correlated with other evidence before escalation.
- Repeated alerts may represent repeated observations of the same behavior.
- JA3 fingerprint matches require contextual validation.
- Suricata action `allowed` means the event was not reported as blocked.
- SMTP queue acceptance does not confirm final delivery.
- Credentials and other sensitive authentication values are excluded from this report.

## 7. Conclusion

Suricata successfully identified suspicious network activity across the three PCAP samples.

AgentTesla showed FTP-based data exfiltration behavior, while VIP Recovery showed SMTP-based exfiltration behavior. The TA577/Pikabot capture contained repeated suspicious JA3 matches and traffic associated with a listed external IP.

Correlating Suricata alerts with Zeek logs and packet-level evidence reduces false conclusions and supports more accurate SOC triage.
<!-- week2-fixes -->
## Review addendum
**Cobalt Strike.** "Cobalt Strike" comes from the sample's public description. The Suricata output for this capture contains only these alert groups: 52 JA3 (SID 2028765), 4 applayer one-direction, 1 HTTP response mismatch, 1 ZeroSSL certificate, 1 Spamhaus DROP. No Cobalt Strike or beacon signature fired, so Cobalt Strike is not treated as confirmed here.
**Suricata mode.** Suricata ran in offline IDS mode on a PCAP file, so no traffic could be blocked; every alert therefore shows action `allowed`. A rule name containing DROP (for example the Spamhaus DROP rule) does not describe what happened to the traffic.
**File analysis (hash only, the sample was not opened).** `TD.zip` (85,834 bytes, SHA256 `83e9f14a2895c3418f1147e712f86d3e22ad7457932914d704ab2238dc4f6d9a`, MD5 `f17dc5b1c30c512137e62993d1df9b2f`) was downloaded by victim 10[.]0[.]0[.]101 from 41[.]185[.]8[.]61 (Host `tsdandassociates[.]co[.]sz`, `GET /w0ks//?YO=1702920835`, 200) at 2023-12-18 17:33:58 UTC. The hash was computed from the reassembled TCP stream. VirusTotal (checked 2026-11-23) flags it with 33/63 vendors, popular threat label `trojan.cryxos/botload`, family labels cryxos, botload and pikabot, categories trojan and downloader; vendor names indicate a JavaScript downloader inside the archive. This supports the sample's Pikabot description. It does not show that the file was executed, and it does not confirm Cobalt Strike. The delivery host may be a compromised legitimate site and must be verified before blocking.
**JA3 clarification (SID 2028765).** The rule matched JA3 `51c64c77e60f3980eea90869b68c58a8` in 52 flows to 22 destination IPs. For `207[.]246[.]99[.]159` it matched only the first, no-SNI connection; the 125 polling connections to `masterunis[.]net` use JA3 `37f463bf4616ecd445d4a1937da06e19`. In all 52 flows the SNI is empty. The rule remains a low-confidence indicator.
**Certificates (Zeek x509.log).** All 21 destinations on non-standard ports present a self-signed certificate (subject equals issuer) with 365-day validity and a random-looking subject (for example CN `cohoba[.]gold`, `estatesmen[.]lighting`). `masterunis[.]net` uses a Let's Encrypt R3 certificate issued 2023-12-18 13:09:48 UTC and `shakyastatuestrade[.]com` a ZeroSSL certificate issued 2023-10-24. Whether this self-signed pattern is a known Pikabot trait has not been verified and is treated as a hypothesis.
**Assessment.** Spamhaus rule (SID 2400032): 154[.]211[.]12[.]126 is also one of the JA3 flow destinations (port 2967, 2 flows). Pikabot overall: delivery confirmed by hash reputation; suspected C2 activity at medium confidence (see protocol-analysis.md).
**VIP Recovery evidence.** Victim 10[.]1[.]31[.]101 (HELO `DESKTOP-WE9H2FM`) contacted 208[.]91[.]198[.]143:587 (`us2[.]smtp[.]mailhostbox[.]com`). Session 1 (20:23:18 UTC) sent 1,562 bytes, session 2 (20:23:22 UTC) sent 100,267 bytes in 96.7 s; both ended with `250 2.0.0 Ok: queued`. STARTTLS was not used. Queue acceptance is not delivery, and the message content was not reviewed.
**AgentTesla evidence.** Victim 10[.]1[.]31[.]101 sent `STOR` to 93[.]89[.]225[.]40:21 at 2025-01-31 20:24:29 UTC (`226 Transfer complete`); the passive data channel (port 56246) carried 883 bytes. The file name follows the pattern `PW_<user>-DESKTOP-WE9H2FM_2025_01_31_20_24_25.html` (user part masked). Both PCAPs use the same host name and are about one minute apart, so they appear to come from the same victim environment.
