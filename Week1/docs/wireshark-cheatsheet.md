## Wireshark / tshark Cheat Sheet (filters actually used in Week 1)

### Display filters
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

### Capture filters (BPF, set in Capture Options, applied before saving)
| Filter | Meaning |
|---|---|
| `host 192.168.247.129` | Only this host |
| `port 53` | Only DNS |
| `tcp port 80` | Only HTTP |

Capture filters drop packets permanently; display filters only hide them. *(Capture-filter behavior described from theory; a hands-on test was not performed in Week 1.)*

### GUI paths
Follow > TCP Stream (right-click packet); Statistics > Protocol Hierarchy / Conversations / Endpoints / I/O Graphs / Capture File Properties; Edit > Packet Comment.

### tshark / capinfos one-liners used
```
capinfos -c -u -a -e file.pcapng                      # packets, duration, times
tshark -r f.pcapng -q -z io,phs                       # protocol hierarchy
tshark -r f.pcapng -q -z conv,tcp                     # TCP conversations (also conv,udp / conv,ip)
tshark -r f.pcapng -Y dns -T fields -e dns.qry.name -e dns.a
tshark -r f.pcapng -Y "tls.handshake.type==1" -T fields -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.ja3
tshark -r f.pcapng -Y smb2 -T fields -e smb2.cmd -e smb2.tree -e smb2.filename
Get-FileHash pcaps\*.pcapng -Algorithm SHA256         # evidence hashes
```
