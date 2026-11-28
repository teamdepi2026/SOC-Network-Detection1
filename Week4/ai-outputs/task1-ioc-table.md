# Week 4 - Task 1: IOC Table (Prompt P4)

_Raw model output, saved unedited. Run on 2026-11-28 with prompt P4 from `../prompts/prompt-library.md`; the claim-by-claim check is in `../validation/validation-table.md`._

| type | value | source capture | confidence | what it was seen doing |
|---|---|---|---|---|
| Domain | ftp[.]gizemetiket[.]com[.]tr | AgentTesla | high | zeek dns.log: A record -> 93[.]89[.]225[.]40; ftp.log uid C8kUoA30MnfOLJh6hf |
| IP | 93[.]89[.]225[.]40 | AgentTesla | high | zeek ftp.log uid C8kUoA30MnfOLJh6hf: STOR at 20:24:29 UTC, reply 226 Transfer complete; ftp-data port 56246 883 bytes; Suricata SIDs 2063399, 2029927 |
| Domain | masterunis[.]net | Pikabot | medium | zeek ssl.log 125 SNI hits; conn.log 126 conns in 277 s |
| IP | 207[.]246[.]99[.]159 | Pikabot | medium | zeek conn.log 126 conns to :443; one flow in SID 2028765 alerts |
| Domain | shakyastatuestrade[.]com | Pikabot | low | zeek x509.log |
| IP | 143[.]95[.]249[.]177 | Pikabot | low | zeek dns.log (shakyastatuestrade[.]com) and ssl.log; about 1.6 MB received in one TLS session |
| Domain | tsdandassociates[.]co[.]sz | Pikabot | high | zeek dns.log and http.log uid C4zegUyE0EwfKmGSe: GET /w0ks/?92444881 200 then /w0ks//?YO=1702920835 200 (85834 bytes zip) |
| IP | 41[.]185[.]8[.]61 | Pikabot | high | zeek dns.log and http.log uid C4zegUyE0EwfKmGSe: GET /w0ks/?92444881 200 then /w0ks//?YO=1702920835

_Note: the raw output ends mid-sentence in the last row; the full evidence for that IOC is claim 8 in the validation table._
