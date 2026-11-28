# Week 4 - P3: Alert Triage

_Raw model output, saved unedited. Run on 2026-11-28 with P3 Alert triage from `../prompts/prompt-library.md` (temperature 0, seed 42, context 16384; see `../logs/run-log-batch2.csv`). The claim-by-claim check is in `../validation/validation-table.md`._

Based on the text provided, here is the classification for each Suricata alert group:

### **Section 2: AgentTesla - FTP Exfiltration**

| SID | Alert | Classification | Reason (from text) |
|---|---|---|---|
| 2063399 | Agent Tesla CnC Exfil via TCP | **True Positive** | "Connection to FTP data endpoint 93.89.225.40:56246, consistent with the observed FTP transfer." |
| 2029927 | AgentTesla Exfil via FTP | **True Positive** | "FTP STOR command and server response 226 Transfer complete." |
| 2047702 | External IP Lookup - ipify.org | **Informational** | "DNS lookup for external IP discovery; not independently malicious." |

### **Section 3: VIP Recovery - SMTP Exfiltration**

| SID | Alert | Classification | Reason (from text) |
|---|---|---|---|
| 2060048 | Snake Keylogger Exfil via SMTP | **True Positive** | "SMTP sessions included authentication, message submission, and server queue acceptance." |
| 2043238 | External IP Lookup - DNS | **Informational** | "DNS lookup for checkip.dyndns.org." |
| 2021378 | External IP Lookup - HTTP | **Informational** | "Repeated HTTP requests to checkip.dyndns.org." |
| 2039190 | Keylogger Style External IP Check | **Informational** | "Matches an external IP-checking behavior, but is not independent proof of a keylogger." |
| 2051430 | External IP Lookup - reallyfreegeoip.org DNS | **Informational** | "DNS lookup observed." |
| 2051431 | External IP Lookup - reallyfreegeoip.org TLS SNI | **Informational** | "TLS SNI observed." |
| 2033967 | Telegram API Domain in TLS SNI | **Informational** | "Telegram domain observed in TLS metadata." |
| 2071628 | Telegram Domain in TLS SNI | **Informational** | "Telegram domain observed in TLS metadata." |
| 2029322 | Telegram API Certificate Observed | **Informational** | "Certificate observation only." |
| 2033966 | Telegram API Domain in DNS Lookup | **Informational** | "Telegram DNS lookup observed." |
| 2071627 | Telegram Domain in DNS Lookup | **Informational** | "Telegram DNS lookup observed." |
| 2071343 | TLS Downgrade to TLS 1.1 or Lower | **Suspicious / Needs Investigation** | "Older TLS negotiation observed; not sufficient by itself to establish malicious activity." |

### **Section 4: TA577 / Pikabot**

| SID | Alert | Classification | Reason (from text) |
|---|---|---|---|
| 2028765 | Possible Dridex - JA3 Hash | **Suspicious / Needs Investigation** | "Rule confidence is Low; the match does not prove Dridex attribution." |
| 2400032 | Spamhaus DROP Listed Traffic Inbound | **True Positive** | "Traffic involving 154.211.12.126 matched the listed-IP rule." |
| 2031231 | ZeroSSL Certificate Observed | **Informational** | "TLS certificate observation only." |
| 2260002 | Applayer Detect Protocol Only One Direction | **Informational** | "Protocol visibility or decoding limitation on internal SMB traffic." |
| 2221010 | HTTP Unable to Match Response to Request | **Informational** | "HTTP request/response correlation issue; not independently malicious." |

### **Section 5: Summary & Addendum Items**

*Note: The following items are derived from the text but do not have specific SID numbers assigned in the main tables.*

| Item | Classification | Reason (from text) |
|---|---|---|
| Cobalt Strike Detection | **Not Observed** | "No Cobalt Strike or beacon signature fired, so Cobalt Strike is not treated as confirmed here." |
| TD.zip File Analysis | **Suspicious / Needs Investigation** | "VirusTotal... flags it with 33/63 vendors, popular threat label `trojan.cryxos/botload`... This supports the sample's Pikabot description." |
| Self-Signed Certificates Pattern | **Informational** (Hypothesis) | "Whether this self-signed pattern is a known Pikabot trait has not been verified and is treated as a hypothesis." |
| VIP Recovery SMTP Delivery | **True Positive** (Behavioral) | "The SMTP alert is supported by the observed SMTP activity. The server accepted two messages into its queue..." |
| AgentTesla FTP Transfer | **True Positive** (Behavioral) | "AgentTesla showed FTP-based data exfiltration behavior... consistent with the observed FTP transfer." |
