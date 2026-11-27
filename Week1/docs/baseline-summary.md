## Baseline Summary

### Capture details
- **File:** `07-baseline.pcapng`, 232 MB, 279,111 packets, 0 dropped
- **SHA256:** `69ef3f7bb9e19b03642e6759a9ca3fcfc33c3e9c77e306fe66772f1086f5a7fe`
- **Time:** 2026-10-25 02:14:42 to 02:48:33 (33 min 51 s). Captured at night; the daytime profile may differ.
- **Host:** 192.168.1.11 (Windows 10 22H2), Ethernet, Dumpcap 4.6.7, no capture filter
- **Rate:** 137 pkt/s, ~880 kbit/s, 110 kB/s, average packet 801 B

### Five numbers
| # | Item | Value |
|---|---|---|
| 1 | Total packets | 279,111 |
| 2 | Top protocol by bytes | **QUIC 49.5%** (110.6 MB); TCP total 49.1% (109.8 MB), TLS 17.0% (37.9 MB) |
| 3 | Top external IP | `156.200.33.13`, 71.5 MB, SNI `*.googlevideo.com` (YouTube video cache) |
| 4 | Top port | 443 (TCP and UDP/QUIC) |
| 5 | Average rate | ~880 kbit/s |

### Protocol mix (Protocol Hierarchy, % of 223.5 MB)
UDP 50.8%, TCP 49.1%, ICMP/IGMP negligible. IPv6: 734 frames (0.26% of frames, 0.04% of bytes). **Plain DNS is only 740 frames (~117 KB, 0.05%)**; the host mostly resolves names over port 443 to Google DNS (8.8.4.4 / 8.8.8.8), probably DoH (SNI not verified). Local noise: STP 1,016, ARP 158, mDNS, SSDP, LLMNR, NBNS, IGMP, DHCPv6, ICMPv6 239, LLDP 2.

### Notable flows
| Flow | Observation | Status |
|---|---|---|
| 156.200.33.13 (UDP/443) | 60 MB down / 2.6 MB up, 1,797 s, SNI googlevideo.com | **Verified** (SNI) |
| 160.79.104.10 (UDP/443) | 935 pkts, SNI `claude.ai` (the analyst's own browser session) | **Verified** (SNI) |
| 162.159.198.2 (UDP/443) | Longest flow: 2,031 s, 6,232 pkts, 842 kB out / 335 kB in | Owner/app unverified |
| 45.240.88.14 (TCP/443) | 46.5 MB in one stream, 44.7 MB down, 836 s | SNI not checked |
| 102.132.103.60 (TCP+UDP/443, TCP/5222) | ~36 MB TCP plus QUIC; 5222 is XMPP (likely messaging) | Owner unverified |
| 52.19.6.74 (TCP/443) | **Largest TCP upload: 3.48 MB out vs 0.41 MB in**, 698 s | SNI not checked |
| 20.210.9.245 (TCP/443) | 22 connections in 19 s, mean interval ~0.9 s, ~12 kB each | Periodic, probably benign (false-positive example) |
| 204.79.197.200 (ICMP) | 14 echo probes with low, rising TTL (3, 4, 4, 4, ...), one Time Exceeded from private address 10.45.16.106 | Traceroute-style probe; owner unverified |
| 20.235.175.49, 95.101.234.88 | SYN-only attempts, no reply | Failed connections |
| 192.168.1.5 | Local device: WS-Discovery (5357) and SSDP | Known local host |

### What's normal here
- Downloads far exceed uploads for video/CDN flows.
- A few huge flows plus hundreds of small flows to CDN and cloud addresses.
- QUIC and encrypted DNS as the default; port 443 dominates; port 80 only to CDNs for short 60-second checks.
- Periodic short bursts to Microsoft/Azure-type addresses.
- Long-lived connections (162.159.198.2, port 5222, port 5228).
- Uploads in the MB range exist (52.19.6.74, 20.209.154.161), so **"any large upload" is not a valid rule**.

### What would be abnormal
- A large upload to a destination absent from this baseline.
- Fixed-interval connections (low jitter) to a rare destination with no known SNI.
- Destination ports outside 443/80/53 to external hosts.
- Plain DNS volume or name length far above 740 frames / short names.
- Long-lived sessions to hosts with no SNI.
- External SMB/RDP/SSH.
