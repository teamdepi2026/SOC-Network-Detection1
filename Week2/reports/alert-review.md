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
| 2071343 | TLS Downgrade to TLS 1.1 or Lower | Suspicious / Needs Investigation | Older TLS negotiation observed; not sufficient by itself to establish malicious activity. |

**Repeated observations:**

SID 2021378 appeared multiple times because the host repeatedly requested external IP information. These events are recorded as repeated observations, not separate confirmed attacks.

**Assessment:**

The SMTP alert is supported by the observed SMTP activity. The server accepted two messages into its queue, but this does not confirm final email delivery.

Telegram-related activity was observed, but the available evidence does not prove Telegram was used for data exfiltration.

SMTP authentication values are intentionally excluded.

## 4. TA577 / Pikabot – Cobalt Strike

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

The Spamhaus rule contains the word DROP, but the corresponding Suricata event reported `action: allowed`. Therefore, the traffic was alerted on, not confirmed blocked.

**Assessment:**

The combination of suspicious TLS fingerprint matches, external communication, and the capture's Pikabot/Cobalt Strike context warrants investigation. Encrypted TLS traffic limits visibility into the actual application payload.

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
