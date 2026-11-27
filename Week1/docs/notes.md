## Capture Notes (all values extracted with tshark/capinfos from the saved PCAPs)

### Capture 1: DNS (`01-dns.pcapng`)
- **File:** 96 packets, 16.4 s, captured 2026-10-23 14:54 on the internet-facing Ethernet interface.
- **Did:** `ipconfig /flushdns`, then `nslookup example.com`.
- **Saw:** 6 DNS frames, all UDP/53 over IPv6 link-local, from the host (`fe80::fa62:...`) to the home router (`fe80::1`), which acts as the resolver.
  - Frames 28/29: PTR query (type 12) for the resolver's own address; nslookup does this first. No name was returned. Reply in 46.5 ms.
  - Frames 30/31: **A** query for `example.com`, answer `104.20.23.154` and `172.66.147.243` (two Cloudflare addresses), 41.9 ms, transaction ID `0x0002` in query and response.
  - Frames 32/34: **AAAA** query, answer `2606:4700:10::6814:179a` and `2606:4700:10::ac42:93f3`, 43.8 ms.
- **Normal:** short names, 91-152 byte packets, one response per query, matching transaction IDs, ~40 ms latency.
- **Suspicious if:** very long or random-looking labels, many TXT/NULL queries, high query rate to one domain, many NXDOMAIN.

### Capture 2: TCP handshake + HTTP (`02-http-handshake.pcapng`)
- **File:** 45 packets, 8.9 s, 2026-10-23 15:04.
- **Did:** `curl.exe -v http://example.com`.
- **Saw:** SYN (frame 20) `192.168.1.11 -> 172.66.147.243`, SYN/ACK (frame 21), final ACK, `GET /` (frame 23, `Host: example.com`, **`User-Agent: curl/8.13.0`**), `200` (frame 26), then FIN/ACK teardown. The curl stream was 11 packets; the rest of the file is background traffic.
- **Normal:** handshake before any data, one request and one response, clean close, User-Agent matches the tool actually used. The destination matches the A record from Capture 1.
- **Suspicious if:** empty, outdated or browser-impersonating User-Agent from a non-browser process; POSTs with large bodies; unexpected destinations.

### Capture 3: HTTPS / TLS (`03-https-tls.pcapng`)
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

### Capture 4: File transfer over HTTP (`04-filetransfer.pcapng`)
- **File:** 30 packets, 79.9 s (capture was left running; the transfer itself took 0.023 s), 2026-10-23 15:35.
- **Did:** Kali VM `python3 -m http.server 8000`; Windows `curl.exe -O http://192.168.247.129:8000/file.txt`.
- **Saw:** one TCP stream `192.168.247.1:50281 <-> 192.168.247.129:8000`, 10 packets, 874 bytes. A->B 5 pkts / 374 B, B->A 5 pkts / 500 B. `GET /file.txt` -> `200`, `Server: SimpleHTTP/0.6 Python/3.14.8`. The body decodes from hex to `this is a test file` (20 bytes) and is fully readable.
- **Normal:** cleartext transfer is readable end to end; the server sends more than the client; the server banner leaks software and version.
- **Suspicious if:** the client side sends far more than it receives (upload), transfers to hosts outside the known set, Python/SimpleHTTP banners on unexpected hosts.

### Capture 5: SSH (`05-ssh.pcapng`)
- **File:** 393 packets, 19.1 s, 2026-10-23 15:41.
- **Did:** `ssh <user>@192.168.247.129`, `ls`, `exit`.
- **Saw:** banners in cleartext: client `SSH-2.0-OpenSSH_for_Windows_9.5`, server `SSH-2.0-OpenSSH_10.5p1 Debian-1`. Key exchange offered `mlkem768x25519-sha256`, `curve25519-sha256`, etc.; then only encrypted packets. Client HASSH: `701158e75b508e76f0410d5d22ef9df0`. Conversation `192.168.247.1:50306 <-> 192.168.247.129:22`: 349 packets, 37,428 B, A->B 166 pkts / 16,641 B, B->A 183 pkts / 20,787 B.
- **Normal:** interactive session = many small packets (~107 B average), balanced in both directions, short, between known internal hosts.
- **Suspicious if:** SSH from or to the internet, long sessions to unknown hosts, one direction far larger than the other (tunneling/exfiltration), unknown HASSH.

### Capture 6: SMB (`06-smb.pcapng`)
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

### Capture 7: Baseline (`07-baseline.pcapng`)
See `baseline-summary.md`.
