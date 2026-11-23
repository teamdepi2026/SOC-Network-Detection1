# Behavioral context (not IOCs)
<!-- week2-fixes -->
These observations are useful for detection logic but are not treated as indicators of compromise on their own.

- VIP Recovery: the victim queried IP-lookup services (checkip.dyndns.org, reallyfreegeoip.org) and Telegram domains. Telegram traffic alone is not proof of exfiltration.
- VIP Recovery: a TLS connection to 149[.]154[.]167[.]220:443 lasted 12.3 s and sent 62,686 bytes while receiving 8,147. The address appears to belong to Telegram's range (not verified). It shows an upload, not what was uploaded.
- Pattern worth a rule: a host asks for its public IP, then contacts a messaging API, then uses SMTP or FTP on a non-corporate server.
- A TLS downgrade alert (SID 2071343) was observed in VIP Recovery; the destination should be recorded before judging it.
