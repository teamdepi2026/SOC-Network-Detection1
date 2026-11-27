# Week 1: Network Foundations & Traffic Capture
Part of **Network Traffic Analysis & C2/Exfiltration Detection for SOC**.

Lab: Windows 10 host + Kali VM (host-only 192.168.247.0/24). Tools: Wireshark/tshark 4.6.7, capinfos.

## Contents
- `reports/week1-report.md`: full report
- `docs/notes.md`: per-capture notes (DNS, HTTP, TLS, file transfer, SSH, SMB)
- `docs/protocol-map.md`: protocol map
- `docs/wireshark-cheatsheet.md`: filters and tshark commands
- `docs/baseline-summary.md`: workstation baseline
- `pcaps/`: lab captures 01-06 and `annotated.pcapng` (the baseline PCAP is **not** published: it contains personal traffic)
- `evidence/`: filter results and I/O graph (mask MAC/IP details)

## Key takeaways
1. Normal first: every Week 2-3 detection depends on this baseline.
2. Encrypted traffic is analyzed through metadata (SNI, JA3, HASSH, size, timing).
3. QUIC is about half of the baseline bytes; plain DNS is almost absent.
4. Large uploads and periodic bursts happen legitimately, so rules must be baseline-aware.
