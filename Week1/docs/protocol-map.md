## Protocol Map

Built from what was observed in the captures. Rows marked *reference* were not captured in this lab.

| Protocol | Port / transport | OSI layer | Observed in this lab | Normal | Suspicious if |
|---|---|---|---|---|---|
| DNS | 53 UDP (TCP for large replies) | L7 | Captures 1 and 7: short A/AAAA/PTR, 40 ms | Short names, 1 reply per query | Long/random labels, TXT floods, high NXDOMAIN rate, tunneling |
| DoH / encrypted DNS | 443 TCP/UDP | L7 | Baseline: traffic to 8.8.4.4:443 (likely DoH, SNI not verified) | Known resolver only | Unknown resolver, DNS bypassing the corporate resolver |
| HTTP | 80 TCP | L7 | Captures 2 and 4: GET/200, curl UA, SimpleHTTP banner | Browsing, OCSP/CRL, updates | Odd User-Agent, large POSTs, `.php/.aspx` with command parameters |
| HTTPS / TLS | 443 TCP | L5-L7 | Capture 3: Client Hello, SNI, JA3 | Known SNIs, stable JA3 | Self-signed certs, rare JA3, fixed-interval beacons |
| QUIC / HTTP/3 | 443 UDP | L4/L7 | Baseline: 49.5% of bytes (YouTube, Cloudflare) | Browser to CDNs | Long QUIC flows to unknown hosts with no SNI |
| SSH | 22 TCP | L7 | Capture 5: banners, KEX, encrypted | Admin sessions between known hosts | Inbound from internet, long sessions, big one-way volume |
| SMB | 445 TCP | L7 | Capture 6: Create/Read/Query Directory, IPC$/srvsvc | Internal file shares | Any external SMB, admin shares from workstations |
| RDP | 3389 TCP | L7 | *Reference, not captured* | Admin from jump host | Exposed to internet, off-hours logins |
| SMTP | 25 / 587 / 465 TCP | L7 | *Reference, not captured* | Mail server only | Workstations sending mail directly |

**Other traffic seen in the baseline (all local or benign):** WS-Discovery 5357 (TCP, with 192.168.1.5), mDNS 5353 (224.0.0.251), SSDP 1900 (239.255.255.250), LLMNR 5355, NBNS/NetBIOS datagram 137/138, XMPP 5222 and push 5228 (long-lived), STP (1,016 frames), ARP, IGMP, LLDP, ICMP/ICMPv6, DHCPv6.

**Layer recap:** Ethernet = L2, IP/ICMP = L3, TCP/UDP = L4, TLS sits between L4 and L7 (encrypts payload, exposes SNI/JA3), HTTP/DNS/SSH/SMB = L7. QUIC runs over UDP and carries TLS 1.3 inside.
