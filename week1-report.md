# Week 1 Report: Network Foundations & Traffic Capture
**Project:** Network Traffic Analysis & C2/Exfiltration Detection for SOC
**Author:** (Seif Weaam Ahmed Balbolah) | **Captures taken:** 2026-10-23 and 2026-10-25

## 1. Executive Summary
Week 1 builds the reference for what normal traffic looks like, so that Weeks 2-3 can recognize C2 beaconing and exfiltration as deviations. Six short lab captures (DNS, HTTP, HTTPS/TLS, HTTP file transfer, SSH, SMB) and one 34-minute baseline of a real Windows workstation were taken, then analyzed with Wireshark and tshark.

Key results:
- Each protocol has a clear "normal" shape: DNS is small and fast; HTTP and SMB expose names and content; TLS and SSH expose only metadata (SNI, JA3, banners, HASSH, sizes, timing).
- The workstation baseline is dominated by **QUIC (49.5% of bytes)**, mostly YouTube. Plain DNS is only 0.05% of traffic because name resolution mostly goes over port 443 to Google DNS (likely DoH).
- Uploads in the MB range and periodic connection bursts occur in normal use. Detection rules in Week 3 must therefore be baseline-aware, not "large upload" or "regular interval" alone.
- Two analysis gaps were found and are documented in section 8 (SMB negotiation not captured; several baseline owners unverified).

## 2. Lab Setup & Methodology
- **Host:** Windows 10 22H2 (AMD Ryzen 5 3600, 16 GB), Wireshark/Dumpcap 4.6.7, Npcap 1.78. Home LAN `192.168.1.0/24`, host `192.168.1.11`.
- **VM:** Kali Linux (OpenSSH 10.5p1, Samba, Python 3.14.8 http.server) on a host-only network `192.168.247.0/24` (Windows `.1`, Kali `.129`).
- **Routine per capture:** state the question, start capture on the correct interface, run one action, stop, save, then filter and record. Internet captures used the Ethernet interface; lab captures (4-6) used the host-only adapter.
- **Post-processing:** all values below were re-extracted from the saved PCAPs with `capinfos` and `tshark` (commands in the cheat sheet), and each PCAP was hashed with SHA256.

## 3. Evidence Integrity
| File | Packets | Duration | SHA256 |
|---|---|---|---|
| 01-dns.pcapng | 96 | 16.4 s | 9AD317F7A7E7E0042CB49D007164825C179421CAA5CDC6D19AE35F5721CACDBA |
| 02-http-handshake.pcapng | 45 | 8.9 s | 7C3630A12A3E3AE399F93127E48D64AB8FEB06EF7F22B1D715B1DE967DDC6EBD |
| 03-https-tls.pcapng | 109 | 8.6 s | 0FA963D9E29B33770C332AA10D1E5F112C31B8EAED20616765ACD469A82C2879 |
| 04-filetransfer.pcapng | 30 | 79.9 s | 251AE4C53A169566C63E26533A3D8D1F08E19CCBEA65EBE9DD4B905E65E757EA |
| 05-ssh.pcapng | 393 | 19.1 s | DCE036E69D4CB382BAB556C03D6C3253A975DEE75643B528D04A599E5469F14F |
| 06-smb.pcapng | 153 | 9.1 s | E45DFB874CEA4BFD367C291F30304166A21591E56A985E270AB705CA55C47405 |
| 07-baseline.pcapng | 279,111 | 2,031 s | 69EF3F7BB9E19B03642E6759A9CA3FCFC33C3E9C77E306FE66772F1086F5A7FE |

Also present but **not analyzed**: `week1_baseline.pcapng` (SHA256 666D86E6...8D69321). Confirm what it is or remove it.
Packet counts from `capinfos` are authoritative; earlier GUI readings differed slightly (02: 40 vs 45, 05: 391 vs 393).

## 4. Captures

#### Capture 1: DNS (`01-dns.pcapng`)
- **File:** 96 packets, 16.4 s, captured 2026-10-23 14:54 on the internet-facing Ethernet interface.
- **Did:** `ipconfig /flushdns`, then `nslookup example.com`.
- **Saw:** 6 DNS frames, all UDP/53 over IPv6 link-local, from the host (`fe80::fa62:...`) to the home router (`fe80::1`), which acts as the resolver.
  - Frames 28/29: PTR query (type 12) for the resolver's own address; nslookup does this first. No name was returned. Reply in 46.5 ms.
  - Frames 30/31: **A** query for `example.com`, answer `104.20.23.154` and `172.66.147.243` (two Cloudflare addresses), 41.9 ms, transaction ID `0x0002` in query and response.
  - Frames 32/34: **AAAA** query, answer `2606:4700:10::6814:179a` and `2606:4700:10::ac42:93f3`, 43.8 ms.
- **Normal:** short names, 91-152 byte packets, one response per query, matching transaction IDs, ~40 ms latency.
- **Suspicious if:** very long or random-looking labels, many TXT/NULL queries, high query rate to one domain, many NXDOMAIN.

#### Capture 2: TCP handshake + HTTP (`02-http-handshake.pcapng`)
- **File:** 45 packets, 8.9 s, 2026-10-23 15:04.
- **Did:** `curl.exe -v http://example.com`.
- **Saw:** SYN (frame 20) `192.168.1.11 -> 172.66.147.243`, SYN/ACK (frame 21), final ACK, `GET /` (frame 23, `Host: example.com`, **`User-Agent: curl/8.13.0`**), `200` (frame 26), then FIN/ACK teardown. The curl stream was 11 packets; the rest of the file is background traffic.
- **Normal:** handshake before any data, one request and one response, clean close, User-Agent matches the tool actually used. The destination matches the A record from Capture 1.
- **Suspicious if:** empty, outdated or browser-impersonating User-Agent from a non-browser process; POSTs with large bodies; unexpected destinations.

#### Capture 3: HTTPS / TLS (`03-https-tls.pcapng`)
- **File:** 109 packets, 8.6 s, 2026-10-23 15:26.
- **Did:** `curl.exe -v --http1.1 https://example.com` (the browser had used QUIC and produced no TLS Client Hello, see Baseline).
- **Saw:** three Client Hellos:

| Destination | SNI | JA3 | Server chose |
|---|---|---|---|
| 104.20.23.154 | `example.com` | `bd0bf25947d4a37404f0424edf4db9ad` | `0xc02b` ECDHE-ECDSA-AES128-GCM-SHA256 (TLS 1.2) |
| 13.107.6.202 (x2) | `cr.m365copilotapp.svc.cloud.microsoft` | `3356e575c6d7ef5882dff81fac569f89` | `0x1302` TLS_AES_256_GCM_SHA384 (TLS 1.3) |

  The curl Client Hello offered 21 cipher suites, TLS 1.2 only (no `supported_versions` extension), JA4 `t12d2109h1_76e208dd3e22_7af1ed941c26`. Payload was encrypted (Application Data only). The two Microsoft Copilot hellos are background traffic captured by accident.
- **Normal:** SNI visible, content hidden, JA3 stable per client program. `bd0bf2...` is the fingerprint of curl/Schannel on this host.
- **Suspicious if:** a JA3 seen only from a rare process, self-signed or short-lived certificates, SNI that does not match the destination, regular beacons to one SNI.

#### Capture 4: File transfer over HTTP (`04-filetransfer.pcapng`)
- **File:** 30 packets, 79.9 s (capture was left running; the transfer itself took 0.023 s), 2026-10-23 15:35.
- **Did:** Kali VM `python3 -m http.server 8000`; Windows `curl.exe -O http://192.168.247.129:8000/file.txt`.
- **Saw:** one TCP stream `192.168.247.1:50281 <-> 192.168.247.129:8000`, 10 packets, 874 bytes. A->B 5 pkts / 374 B, B->A 5 pkts / 500 B. `GET /file.txt` -> `200`, `Server: SimpleHTTP/0.6 Python/3.14.8`. The body decodes from hex to `this is a test file` (20 bytes) and is fully readable.
- **Normal:** cleartext transfer is readable end to end; the server sends more than the client; the server banner leaks software and version.
- **Suspicious if:** the client side sends far more than it receives (upload), transfers to hosts outside the known set, Python/SimpleHTTP banners on unexpected hosts.

#### Capture 5: SSH (`05-ssh.pcapng`)
- **File:** 393 packets, 19.1 s, 2026-10-23 15:41.
- **Did:** `ssh <user>@192.168.247.129`, `ls`, `exit`.
- **Saw:** banners in cleartext: client `SSH-2.0-OpenSSH_for_Windows_9.5`, server `SSH-2.0-OpenSSH_10.5p1 Debian-1`. Key exchange offered `mlkem768x25519-sha256`, `curve25519-sha256`, etc.; then only encrypted packets. Client HASSH: `701158e75b508e76f0410d5d22ef9df0`. Conversation `192.168.247.1:50306 <-> 192.168.247.129:22`: 349 packets, 37,428 B, A->B 166 pkts / 16,641 B, B->A 183 pkts / 20,787 B.
- **Normal:** interactive session = many small packets (~107 B average), balanced in both directions, short, between known internal hosts.
- **Suspicious if:** SSH from or to the internet, long sessions to unknown hosts, one direction far larger than the other (tunneling/exfiltration), unknown HASSH.

#### Capture 6: SMB (`06-smb.pcapng`)
- **File:** 153 packets, 9.1 s, 2026-10-23 16:50. A single TCP conversation `192.168.247.1:50451 <-> 192.168.247.129:445`: 153 frames, 34 kB (76 frames / 18 kB one way, 77 frames / 15 kB the other).
- **Did:** opened `\\192.168.247.129\share` and `file.txt` from Windows.
- **Saw (SMB2 command numbers decoded):**
  - Frames 1-110 and 129-152: Create (5), Close (6), Get Info (16), IOCTL (11), Query Directory (14), Change Notify (15) and Cancel (12) on the share root and on `file.txt`; directory listings return `.`, `..`, `file.txt`. This is Windows Explorer polling the share.
  - Frame 59: **Read (8) of `file.txt`**.
  - Frames 111-128: Tree Connect (3) to **`\\192.168.247.129\IPC$`** and traffic on the **`srvsvc`** pipe: share enumeration (MITRE T1135 pattern, benign here).
  - No Negotiate (0), Session Setup (1) or TCP SYN appear: the connection already existed when the capture started (left over from earlier tests). The **dialect and the account name are therefore not in this PCAP**.
- **Normal:** SMB between internal hosts, file and share names visible even though login is authenticated.
- **Suspicious if:** SMB to or from external IPs, `ADMIN$`/`C$` from workstations, many Create/Read/Write operations in a short time, IPC$ + srvsvc/samr enumeration from a non-admin host.
- **Optional re-capture (3 min):** `net use * /delete`, start capture, reconnect to the share. That adds Negotiate, Session Setup (username) and the dialect.

#### Capture 7: Baseline (`07-baseline.pcapng`)
See `baseline-summary.md`.

## 5. Baseline

#### Capture details
- **File:** `07-baseline.pcapng`, 232 MB, 279,111 packets, 0 dropped
- **SHA256:** `69ef3f7bb9e19b03642e6759a9ca3fcfc33c3e9c77e306fe66772f1086f5a7fe`
- **Time:** 2026-10-25 02:14:42 to 02:48:33 (33 min 51 s). Captured at night; the daytime profile may differ.
- **Host:** 192.168.1.11 (Windows 10 22H2), Ethernet, Dumpcap 4.6.7, no capture filter
- **Rate:** 137 pkt/s, ~880 kbit/s, 110 kB/s, average packet 801 B

#### Five numbers
| # | Item | Value |
|---|---|---|
| 1 | Total packets | 279,111 |
| 2 | Top protocol by bytes | **QUIC 49.5%** (110.6 MB); TCP total 49.1% (109.8 MB), TLS 17.0% (37.9 MB) |
| 3 | Top external IP | `156.200.33.13`, 71.5 MB, SNI `*.googlevideo.com` (YouTube video cache) |
| 4 | Top port | 443 (TCP and UDP/QUIC) |
| 5 | Average rate | ~880 kbit/s |

#### Protocol mix (Protocol Hierarchy, % of 223.5 MB)
UDP 50.8%, TCP 49.1%, ICMP/IGMP negligible. IPv6: 734 frames (0.26% of frames, 0.04% of bytes). **Plain DNS is only 740 frames (~117 KB, 0.05%)**; the host mostly resolves names over port 443 to Google DNS (8.8.4.4 / 8.8.8.8), probably DoH (SNI not verified). Local noise: STP 1,016, ARP 158, mDNS, SSDP, LLMNR, NBNS, IGMP, DHCPv6, ICMPv6 239, LLDP 2.

#### Notable flows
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

#### What's normal here
- Downloads far exceed uploads for video/CDN flows.
- A few huge flows plus hundreds of small flows to CDN and cloud addresses.
- QUIC and encrypted DNS as the default; port 443 dominates; port 80 only to CDNs for short 60-second checks.
- Periodic short bursts to Microsoft/Azure-type addresses.
- Long-lived connections (162.159.198.2, port 5222, port 5228).
- Uploads in the MB range exist (52.19.6.74, 20.209.154.161), so **"any large upload" is not a valid rule**.

#### What would be abnormal
- A large upload to a destination absent from this baseline.
- Fixed-interval connections (low jitter) to a rare destination with no known SNI.
- Destination ports outside 443/80/53 to external hosts.
- Plain DNS volume or name length far above 740 frames / short names.
- Long-lived sessions to hosts with no SNI.
- External SMB/RDP/SSH.

## 6. Protocol Map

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

## 7. Wireshark Cheat Sheet

#### Display filters
| Filter | Meaning |
|---|---|
| `dns` | All DNS packets |
| `dns.qry.name contains "example"` | Queries for a name |
| `ip.addr == 192.168.247.129` | Traffic to or from a host |
| `ip.src == x` / `ip.dst == x` | Direction-specific |
| `tcp.port == 8000` | One TCP port |
| `tcp.flags.syn==1 && tcp.flags.ack==0` | New connection attempts (scan detection in Week 3) |
| `tcp.flags.syn==1` | SYN and SYN/ACK (handshake start) |
| `tcp.stream eq 2` | One TCP conversation (Follow TCP Stream sets this) |
| `http`, `http.request`, `http.request.method=="POST"` | HTTP traffic and requests |
| `tls.handshake.type==1` | TLS Client Hello |
| `tls.handshake.type==2` | TLS Server Hello (chosen cipher) |
| `tls.handshake.extensions_server_name` | SNI field |
| `quic` | QUIC / HTTP/3 (why browser HTTPS showed no TLS) |
| `ssh`, `ssh.protocol`, `ssh.kex.hassh` | SSH banners and HASSH fingerprint |
| `smb2`, `smb2.cmd == 8` | SMB2 traffic, Read commands |
| `icmp.type==8` / `icmp.type==11` | Echo request / Time Exceeded |
| `frame contains "password"` | Text search in any packet |
| `!(arp \|\| dns)` | Hide noise |

#### Capture filters (BPF, set in Capture Options, applied before saving)
| Filter | Meaning |
|---|---|
| `host 192.168.247.129` | Only this host |
| `port 53` | Only DNS |
| `tcp port 80` | Only HTTP |

Capture filters drop packets permanently; display filters only hide them. *(Capture-filter behavior described from theory; a hands-on test was not performed in Week 1.)*

#### GUI paths
Follow > TCP Stream (right-click packet); Statistics > Protocol Hierarchy / Conversations / Endpoints / I/O Graphs / Capture File Properties; Edit > Packet Comment.

#### tshark / capinfos one-liners used
```
capinfos -c -u -a -e file.pcapng                      # packets, duration, times
tshark -r f.pcapng -q -z io,phs                       # protocol hierarchy
tshark -r f.pcapng -q -z conv,tcp                     # TCP conversations (also conv,udp / conv,ip)
tshark -r f.pcapng -Y dns -T fields -e dns.qry.name -e dns.a
tshark -r f.pcapng -Y "tls.handshake.type==1" -T fields -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3
tshark -r f.pcapng -Y smb2 -T fields -e smb2.cmd -e smb2.tree -e smb2.filename
Get-FileHash pcaps\*.pcapng -Algorithm SHA256         # evidence hashes
```

## 8. Findings, Gaps and Corrections
**Unverified items (do not state as fact until checked):**
| Item | Current status | How to verify |
|---|---|---|
| Owner/SNI of 45.240.88.14, 52.19.6.74, 102.132.103.60, 162.159.198.2, 20.209.154.161, 20.210.9.245 | Unknown; cloud/CDN guesses only | `tshark -r pcaps\07-baseline.pcapng -Y "tls.handshake.type==1 && ip.dst==<IP>" -T fields -e tls.handshake.extensions_server_name`, then whois |
| DoH to 8.8.4.4 / 8.8.8.8 | Likely (port 443 to Google DNS) | Check SNI `dns.google` on the same flows |
| 10.45.16.106 / 204.79.197.200 ICMP | Traceroute-style probes (low rising TTL, Time Exceeded) | Identify the process that ran them (Windows network diagnostics, tracert) |

**Gaps:**
- Capture 6 started mid-connection: no Negotiate/Session Setup, so no SMB dialect or account name.
- Capture filters were not tested hands-on (skipped). The annotated PCAP and I/O graph are tracked in the appendix.
- The baseline was taken at night (02:14-02:48), so the daytime profile may differ; it also contains personal browsing and must not be published.

**Corrections to earlier working notes (made during analysis):**
- IPv6 is 0.26% of frames, not 0.4%.
- Plain DNS is 740 frames in total; the large packet counts to 8.8.4.4 are encrypted DNS on port 443, not UDP/53.
- Large uploads do occur in a normal baseline (up to 3.5 MB to one host), so the Week 3 exfiltration logic must compare against per-destination history.
- Mean interval of the 20.210.9.245 burst is ~0.9 s (not 0.87 s).

## 9. Key Takeaways for Weeks 2-3
1. Isolate the stream first (`tcp.stream eq N`); real captures are noisy (Copilot and local discovery appeared in a 9-second test).
2. In encrypted traffic, detection relies on metadata: SNI, JA3/JA4, HASSH, byte ratios, timing, duration.
3. QUIC hides TLS Client Hellos from TCP-only filters; hunt on both TCP and UDP/443.
4. Direction matters: downloads dominate normally; sustained upload to a rare destination is the exfiltration indicator.
5. Periodic bursts exist legitimately (20.210.9.245); beaconing rules need jitter, duration, destination rarity and SNI together.
6. Fingerprints recorded for this host: JA3 `bd0bf259...` (curl/Schannel), HASSH `701158e7...` (OpenSSH for Windows 9.5).

## Appendix: Pending Hands-on Deliverables
- [ ] `annotated.pcapng`: open `02-http-handshake.pcapng`, add Packet Comments to SYN (frame 20), SYN/ACK (21), the ACK, GET (23) and 200 (26), then Save As.
- [ ] `screenshots/io-graph.png`: Statistics > I/O Graphs on the baseline.
- [x] Capture-filter hands-on test: skipped by decision (listed as a limitation).
- [ ] (Optional) Re-capture SMB after `net use * /delete` to obtain Negotiate/Session Setup.
- [ ] Do **not** upload `07-baseline.pcapng` or `week1_baseline.pcapng` to a public repository.
