import io
import struct
from datetime import datetime, timezone
import pandas as pd
from scapy.all import IP, IPv6, DNSQR, TCP, UDP, Ether


def flows(packets):
    buckets = {}
    for p in packets:
        ip = p.getlayer(IP) or p.getlayer(IPv6)
        if ip is None:
            continue
        proto = "TCP" if TCP in ip else "UDP" if UDP in ip else "OTHER"
        port = int(getattr(ip, "dport", 0))
        t = float(p.time)
        key = (ip.src, ip.dst, proto, port, int(t // 10))
        row = buckets.setdefault(
            key,
            dict(
                timestamp=datetime.fromtimestamp(t, timezone.utc).isoformat(),
                source_ip=ip.src,
                dest_ip=ip.dst,
                protocol=proto,
                dest_port=port,
                bytes=0,
                packets=0,
                duration=0,
                dns_length=0,
            ),
        )
        row["bytes"] += len(p)
        row["packets"] += 1
        row["duration"] = max(
            row["duration"], t - datetime.fromisoformat(row["timestamp"]).timestamp()
        )
        if DNSQR in p:
            row["dns_length"] = max(row["dns_length"], len(p[DNSQR].qname))
    return pd.DataFrame(buckets.values())


def packets(raw):
    # Parse bounded classic Ethernet PCAP only. Reject compressed and oversized records.
    magic = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}
    endian = magic.get(raw[:4])
    if not endian or len(raw) < 24 or struct.unpack_from(endian + "I", raw, 20)[0] != 1:
        raise ValueError("Expected classic Ethernet PCAP (microseconds)")
    pos = 24
    for _ in range(50000):
        if pos == len(raw):
            return
        sec, usec, size, _ = struct.unpack_from(endian + "IIII", raw, pos)
        pos += 16
        if not 14 <= size <= 65535 or pos + size > len(raw):
            raise ValueError("Invalid frame")
        p = Ether(raw[pos : pos + size])
        p.time = sec + usec / 1e6
        yield p
        pos += size
    if pos < len(raw):
        raise ValueError("PCAP exceeds 50,000 frames")
