#!/usr/bin/env python3
"""Generate the small synthetic traces used by the FlowMeter tests.

Every trace uses documentation addresses (192.0.2.0/24, 2001:db8::/32) and fixed
timestamps, so the output is reproducible. Each function's docstring says what its
trace contains and which values the tests expect from it.

usage: generate.py [output-dir]      (default: the directory of this script)
needs: scapy (only to regenerate the traces, not to run the tests)
"""
import os
import struct
import sys

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (IPv6, ICMPv6EchoReply, ICMPv6EchoRequest,
                                IPv6ExtHdrDestOpt, IPv6ExtHdrFragment,
                                IPv6ExtHdrHopByHop, IPv6ExtHdrSegmentRouting)
from scapy.layers.l2 import Ether
from scapy.packet import Raw

T0 = 1700000000  # 2023-11-14 22:13:20 UTC
MAC_C, MAC_S = "02:00:00:00:00:01", "02:00:00:00:00:02"


def write_pcap(path, records, snaplen=65535):
    """records: (time in microseconds since T0, packet[, options]), where a packet is
    a scapy packet or its bytes. Packets longer than snaplen are written truncated,
    as a capture with that snaplen would be. Options: "snaplen" cuts this packet
    only; "trailer" adds bytes after the packet, as some capture devices do."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, 1))
        for rec in records:
            usec, pkt = rec[0], rec[1]
            opts = rec[2] if len(rec) > 2 else {}
            raw = bytes(pkt) + opts.get("trailer", b"")
            cap = raw[:min(snaplen, opts.get("snaplen", snaplen))]
            sec, us = divmod(usec, 1000000)
            f.write(struct.pack("<IIII", T0 + sec, us, len(cap), len(raw)))
            f.write(cap)


def zero_ip_length(pkt):
    """The bytes of an Ethernet frame with the IP length field set to 0, as captures
    on a host with TCP segmentation offload show large segments."""
    raw = bytearray(bytes(pkt))
    if raw[14] >> 4 == 4:
        raw[16:18] = b"\x00\x00"  # IPv4 total length
    else:
        raw[18:20] = b"\x00\x00"  # IPv6 payload length
    return bytes(raw)


class Conn:
    """A TCP connection between a client and a server with correct sequence numbers."""

    def __init__(self, ip, c, s, cport, sport):
        self.ip, self.c, self.s, self.cport, self.sport = ip, c, s, cport, sport
        self.seq = {True: 1000, False: 5000}  # True: client side

    def pkt(self, from_client, flags, payload=b"", ip_kw=None, l3=None):
        src, dst = (self.c, self.s) if from_client else (self.s, self.c)
        sp, dp = (self.cport, self.sport) if from_client else (self.sport, self.cport)
        seq = self.seq[from_client]
        ack = self.seq[not from_client] if "A" in flags else 0
        layer3 = l3 if l3 is not None else self.ip(src=src, dst=dst, **(ip_kw or {}))
        p = Ether(src=MAC_C if from_client else MAC_S, dst=MAC_S if from_client else MAC_C) / \
            layer3 / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=8192 if from_client else 16384)
        if payload:
            p = p / Raw(payload)
        self.seq[from_client] += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
        return p


def handshake(cn, t, ecn=False):
    return [(t, cn.pkt(True, "SEC" if ecn else "S")),
            (t + 1000, cn.pkt(False, "SAE" if ecn else "SA")),
            (t + 2000, cn.pkt(True, "A"))]


def close(cn, t):
    return [(t, cn.pkt(True, "FA")), (t + 1000, cn.pkt(False, "FA")), (t + 2000, cn.pkt(True, "A"))]


def ecn_handshake():
    """ECN negotiation: SYN with ECE+CWR, SYN-ACK with ECE. Expected CWR 1, ECE 2."""
    cn = Conn(IP, "192.0.2.1", "192.0.2.2", 40000, 80)
    r = handshake(cn, 0, ecn=True)
    r += [(3000, cn.pkt(True, "PA", b"q" * 100)), (4000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 5000)
    return r


def ipv6_ext_headers():
    """One connection per extension-header layout, each carrying 100 bytes from the
    client and 200 from the server, plus UDP behind Destination Options."""
    layouts = [
        ("none", lambda: []),
        ("dstopts", lambda: [IPv6ExtHdrDestOpt()]),
        ("hopbyhop", lambda: [IPv6ExtHdrHopByHop()]),
        ("hbh+dstopts", lambda: [IPv6ExtHdrHopByHop(), IPv6ExtHdrDestOpt()]),
        ("segment-routing", lambda: None),  # built per direction below
        ("atomic-fragment", lambda: [IPv6ExtHdrFragment(offset=0, m=0, id=7)]),
    ]
    r, t = [], 0
    for i, (name, exts) in enumerate(layouts):
        c, s = f"2001:db8::{i + 1}:1", f"2001:db8::{i + 1}:2"
        cn = Conn(IPv6, c, s, 40000 + i, 80)

        def l3(from_client):
            src, dst = (c, s) if from_client else (s, c)
            base = IPv6(src=src, dst=dst)
            if name == "segment-routing":
                return base / IPv6ExtHdrSegmentRouting(addresses=[dst], segleft=0)
            for e in exts():
                base = base / e
            return base

        for step, (fc, fl, pl) in enumerate([(True, "S", b""), (False, "SA", b""), (True, "A", b""),
                                              (True, "PA", b"q" * 100), (False, "PA", b"r" * 200),
                                              (True, "FA", b""), (False, "FA", b""), (True, "A", b"")]):
            r.append((t + step * 1000, cn.pkt(fc, fl, pl, l3=l3(fc))))
        t += 100000
    # UDP behind Destination Options: 100 bytes out, 200 back
    c, s = "2001:db8::99:1", "2001:db8::99:2"
    r.append((t, Ether(src=MAC_C, dst=MAC_S) / IPv6(src=c, dst=s) / IPv6ExtHdrDestOpt() / UDP(sport=40099, dport=5000) / Raw(b"q" * 100)))
    r.append((t + 1000, Ether(src=MAC_C, dst=MAC_S) / IPv6(src=s, dst=c) / IPv6ExtHdrDestOpt() / UDP(sport=5000, dport=40099) / Raw(b"r" * 200)))
    return r


def bulk():
    """Bulk transfers (bulk_min_length 5, bulk_timeout 1 s).

    A: server bulk of 10, client data, server bulk of 5, client data, close.
       Two server bulks: 7.5 packets per bulk on average.
    B: the server talks first: 5 data packets 10 ms apart, starting 0.5 s after its
       SYN-ACK. One bulk lasting 40 ms.
    C: client data packets 1.5 s apart with pure ACKs from the client in between:
       no bulk, because two data packets are more than bulk_timeout apart.
    """
    r = []
    a = Conn(IP, "192.0.2.10", "192.0.2.20", 40010, 80)
    t = 0
    r += handshake(a, t)
    t = 10000
    r += [(t + i * 10000, a.pkt(False, "A", b"x" * 1000)) for i in range(10)]
    t += 100000
    r.append((t, a.pkt(True, "PA", b"y" * 10)))
    t += 10000
    r += [(t + i * 10000, a.pkt(False, "A", b"x" * 500)) for i in range(5)]
    t += 50000
    r.append((t, a.pkt(True, "PA", b"y" * 10)))
    r += close(a, t + 10000)

    b = Conn(IP, "192.0.2.11", "192.0.2.21", 40011, 25)
    t = 1000000
    r += handshake(b, t)
    t += 1000 + 500000
    r += [(t + i * 10000, b.pkt(False, "PA", b"220 banner" + b"z" * 90)) for i in range(5)]
    r += close(b, t + 100000)

    c = Conn(IP, "192.0.2.12", "192.0.2.22", 40012, 80)
    t = 2000000
    r += handshake(c, t)
    t += 10000
    for i in range(5):
        r.append((t + i * 1500000, c.pkt(True, "PA", b"d" * 100)))
        r.append((t + i * 1500000 + 750000, c.pkt(True, "A")))
    r += close(c, t + 5 * 1500000)
    r.sort(key=lambda x: x[0])
    return r


def same_host():
    """A connection between two ports of one host: 100 bytes from the client port,
    200 from the server port."""
    cn = Conn(IP, "192.0.2.30", "192.0.2.30", 40030, 8080)
    r = handshake(cn, 0)
    r += [(3000, cn.pkt(True, "PA", b"q" * 100)), (4000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 5000)
    return r


def flip():
    """The capture starts at the server's SYN-ACK. The server port (9999) is not a
    likely server port, so Zeek first takes the SYN-ACK sender as originator, then
    flips the roles when the client's ACK arrives: the client is the originator in
    conn.log and the SYN-ACK is a backward packet."""
    cn = Conn(IP, "192.0.2.40", "192.0.2.41", 40040, 9999)
    cn.seq[True] += 1  # the client's SYN was not captured
    r = [(0, cn.pkt(False, "SA")), (1000, cn.pkt(True, "A")),
         (2000, cn.pkt(True, "PA", b"q" * 100)), (3000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 4000)
    return r


def truncated():
    """Captured with a 96-byte snaplen: TCP with ECN, UDP and IPv6 TCP. Headers are
    complete in the capture, payloads are cut."""
    r = []
    cn = Conn(IP, "192.0.2.50", "192.0.2.51", 40050, 80)
    r += handshake(cn, 0, ecn=True)
    r += [(3000, cn.pkt(True, "PA", b"q" * 100, ip_kw={"tos": 2})),
          (4000, cn.pkt(False, "PAC", b"r" * 200, ip_kw={"tos": 2}))]
    r += close(cn, 5000)
    r += [(10000, Ether(src=MAC_C, dst=MAC_S) / IP(src="192.0.2.52", dst="192.0.2.53") / UDP(sport=40052, dport=53) / Raw(b"u" * 300)),
          (11000, Ether(src=MAC_C, dst=MAC_S) / IP(src="192.0.2.53", dst="192.0.2.52") / UDP(sport=53, dport=40052) / Raw(b"v" * 400))]
    c6 = Conn(IPv6, "2001:db8::50:1", "2001:db8::50:2", 40054, 443)
    r += handshake(c6, 20000)
    r += [(23000, c6.pkt(True, "PA", b"q" * 100)), (24000, c6.pkt(False, "PA", b"r" * 200))]
    r += close(c6, 25000)
    return r


def icmp_short():
    """ICMP echoes with 0, 4 and 56 data bytes (IPv4) and 0 and 56 (IPv6). The ICMP
    header is 8 bytes in every case."""
    r, t = [], 0
    for i, size in enumerate((0, 4, 56)):
        c, s = f"192.0.2.6{i}", "192.0.2.70"
        r.append((t, Ether(src=MAC_C, dst=MAC_S) / IP(src=c, dst=s) / ICMP(type=8, id=i + 1, seq=1) / Raw(b"p" * size)))
        r.append((t + 1000, Ether(src=MAC_C, dst=MAC_S) / IP(src=s, dst=c) / ICMP(type=0, id=i + 1, seq=1) / Raw(b"p" * size)))
        t += 10000
    for i, size in enumerate((0, 56)):
        c, s = f"2001:db8::60:{i + 1}", "2001:db8::70:1"
        r.append((t, Ether(src=MAC_C, dst=MAC_S) / IPv6(src=c, dst=s) / ICMPv6EchoRequest(id=i + 1, seq=1, data=b"p" * size)))
        r.append((t + 1000, Ether(src=MAC_C, dst=MAC_S) / IPv6(src=s, dst=c) / ICMPv6EchoReply(id=i + 1, seq=1, data=b"p" * size)))
        t += 10000
    return r


def timing():
    """UDP packets at 0, 0.5, 2.0, 8.0 and 8.2 s: subflows start after the 1.5 s and
    6 s gaps (3 subflows); the 6 s gap is the only idle period; two active periods of
    2.0 s and 0.2 s."""
    c, s = "192.0.2.80", "192.0.2.81"
    r = []
    for usec, fwd in ((0, True), (500000, False), (2000000, True), (8000000, False), (8200000, True)):
        src, dst = (c, s) if fwd else (s, c)
        sp, dp = (40080, 9000) if fwd else (9000, 40080)
        r.append((usec, Ether(src=MAC_C, dst=MAC_S) / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(b"t" * 50)))
    return r


def active_zero():
    """Two UDP connections, each with packets at 0 and 1 s and, after an idle period of
    10 s, one packet (A) or two packets with the same timestamp (B). A run of packets
    that lasts 0 has no active period: both have one active period, of 1 s."""
    a, b = ("192.0.2.172", "192.0.2.173"), ("192.0.2.174", "192.0.2.175")
    def pkt(cn, sp):
        return Ether(src=MAC_C, dst=MAC_S) / IP(src=cn[0], dst=cn[1]) / UDP(sport=sp, dport=9000) / Raw(b"z" * 20)
    return [(0, pkt(a, 40172)), (0, pkt(b, 40174)), (1000000, pkt(a, 40172)), (1000000, pkt(b, 40174)),
            (11000000, pkt(a, 40172)), (11000000, pkt(b, 40174)), (11000000, pkt(b, 40174))]


def ip_length_zero():
    """Segmentation offload: the client's three 1000-byte data segments have an IP
    length of 0, over IPv4 and over IPv6. FlowMeter takes the length from the capture.
    Zeek (with -C) does the same for IPv4; it rejects the IPv6 segments as truncated, so
    conn.log leaves them out. Expected in FlowMeter per connection: 3000 payload bytes
    forward, 200 backward, 3 forward PSH flags, and every packet's TCP header."""
    r = []
    for i, (ip, c, s) in enumerate(((IP, "192.0.2.100", "192.0.2.101"),
                                    (IPv6, "2001:db8::100:1", "2001:db8::100:2"))):
        cn = Conn(ip, c, s, 40100 + i, 80)
        t = i * 100000
        r += handshake(cn, t)
        for k in range(3):
            r.append((t + 3000 + k * 1000, zero_ip_length(cn.pkt(True, "PA", b"q" * 1000))))
        r += [(t + 6000, cn.pkt(False, "A")), (t + 7000, cn.pkt(False, "PA", b"r" * 200))]
        r += close(cn, t + 8000)
    return r


def trailer():
    """A capture with a 96-byte snaplen whose frames end with an 8-byte trailer, as some
    capture devices add: 100 bytes forward, 200 backward, every TCP header complete."""
    cn = Conn(IP, "192.0.2.110", "192.0.2.111", 40110, 80)
    r = handshake(cn, 0)
    r += [(3000, cn.pkt(True, "PA", b"q" * 100)), (4000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 5000)
    return [(usec, pkt, {"trailer": b"TRAILER!"}) for usec, pkt in r]


def tcp_header_bad():
    """Two bad client data packets. The first is cut 6 bytes into its TCP header: Zeek
    drops it, and it is in neither conn.log nor flowmeter.log. The second has a TCP
    data offset of 0: Zeek reports a 0-byte TCP header, so the forward header minimum
    is 0 and its 20 header bytes count as payload (100 + 20)."""
    cn = Conn(IP, "192.0.2.115", "192.0.2.116", 40115, 80)
    r = handshake(cn, 0)
    r.append((3000, cn.pkt(True, "PA", b"q" * 100), {"snaplen": 40}))
    bad = cn.pkt(True, "PA", b"q" * 100)
    bad[TCP].dataofs = 0
    r += [(4000, bad), (5000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 6000)
    return r


def same_host_icmp():
    """Echo requests and replies from a host to itself: two with 56 data bytes and one
    with none. Zeek tells the sides apart by the message type: 3 requests forward,
    3 replies backward."""
    h = "192.0.2.120"
    r = []
    for k, size in enumerate((56, 56, 0)):
        r.append((k * 10000, Ether(src=MAC_C, dst=MAC_S) / IP(src=h, dst=h) / ICMP(type=8, id=1, seq=k) / Raw(b"p" * size)))
        r.append((k * 10000 + 1000, Ether(src=MAC_C, dst=MAC_S) / IP(src=h, dst=h) / ICMP(type=0, id=1, seq=k) / Raw(b"p" * size)))
    return r


def out_of_order():
    """UDP packets stamped 3.0, 3.1 and 2.0 s: the last one goes back in time. Time
    does not go back within a connection, so the flow lasts 0.1 s, with gaps of 0.1 s
    and 0."""
    c, s = "192.0.2.125", "192.0.2.126"
    r = []
    for usec, fwd in ((3000000, True), (3100000, False), (2000000, True)):
        src, dst = (c, s) if fwd else (s, c)
        sp, dp = (40125, 9000) if fwd else (9000, 40125)
        r.append((usec, Ether(src=MAC_C, dst=MAC_S) / IP(src=src, dst=dst) / UDP(sport=sp, dport=dp) / Raw(b"o" * 20)))
    return r


def interleaved():
    """Two UDP connections, in capture order: A at 0, B at 10 ms, A at 5 ms, A at 20 ms.
    A's packets are in time order, but its second one is stamped earlier than B's,
    so Zeek's network time is still 10 ms when it arrives. A's gaps are 5 ms and
    15 ms (flow_iat.min 5000, flow_iat.max 15000 us); its flow lasts 20 ms."""
    a, b = ("192.0.2.160", "192.0.2.161"), ("192.0.2.162", "192.0.2.163")
    def pkt(cn, sp):
        return Ether(src=MAC_C, dst=MAC_S) / IP(src=cn[0], dst=cn[1]) / UDP(sport=sp, dport=9000) / Raw(b"i" * 20)
    return [(0, pkt(a, 40160)), (10000, pkt(b, 40162)), (5000, pkt(a, 40160)), (20000, pkt(a, 40160))]


def late_last():
    """Two UDP connections, in capture order: A at 0, B at 10 ms, A at 5 ms. A's last
    packet is stamped earlier than B's, which came before it: A lasts 5 ms, as in
    conn.log, with one gap of 5 ms."""
    a, b = ("192.0.2.164", "192.0.2.165"), ("192.0.2.166", "192.0.2.167")
    def pkt(cn, sp):
        return Ether(src=MAC_C, dst=MAC_S) / IP(src=cn[0], dst=cn[1]) / UDP(sport=sp, dport=9000) / Raw(b"l" * 20)
    return [(0, pkt(a, 40164)), (10000, pkt(b, 40166)), (5000, pkt(a, 40164))]


def stamped_ahead():
    """Two UDP connections, in capture order: X at 0 and 30 s, then Y at 20, 30 and
    50 ms. X's second packet is stamped 30 s ahead of the packets after it, and Y
    keeps its own times: it lasts 30 ms, with gaps of 10 and 20 ms."""
    x, y = ("192.0.2.168", "192.0.2.169"), ("192.0.2.170", "192.0.2.171")
    def pkt(cn, sp):
        return Ether(src=MAC_C, dst=MAC_S) / IP(src=cn[0], dst=cn[1]) / UDP(sport=sp, dport=9000) / Raw(b"s" * 20)
    return [(0, pkt(x, 40168)), (30000000, pkt(x, 40168)),
            (20000, pkt(y, 40170)), (30000, pkt(y, 40170)), (50000, pkt(y, 40170))]


def bad_checksum():
    """One data packet in each direction has an invalid TCP checksum. Without -C, Zeek
    rejects them and conn.log does not count them; FlowMeter does, and reports one
    packet per direction that conn.log leaves out."""
    cn = Conn(IP, "192.0.2.130", "192.0.2.131", 40130, 80)
    r = handshake(cn, 0)
    bad_fwd = cn.pkt(True, "PA", b"q" * 100)
    bad_fwd[TCP].chksum = 0xBAD
    bad_bwd = cn.pkt(False, "PA", b"r" * 200)
    bad_bwd[TCP].chksum = 0xBAD
    r += [(3000, bad_fwd), (4000, bad_bwd),
          (5000, cn.pkt(True, "PA", b"q" * 100)), (6000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 7000)
    return r


def flip_retransmit():
    """As in flip.pcap, the capture starts at the server's SYN-ACK to a port that is not
    a likely server port (9999), but the server sends it three times before the client's
    ACK makes Zeek flip the roles. Zeek's packet counts in conn.log follow the flip from
    Zeek 8.0.5 on: 4 forward and 5 backward packets, as in FlowMeter, and none left
    out."""
    cn = Conn(IP, "192.0.2.140", "192.0.2.141", 40140, 9999)
    cn.seq[True] += 1  # the client's SYN was not captured
    sa = [cn.pkt(False, "SA") for _ in range(3)]
    for p in sa[1:]:
        p[TCP].seq = sa[0][TCP].seq  # retransmissions of the first SYN-ACK
    cn.seq[False] = sa[0][TCP].seq + 1
    r = [(0, sa[0]), (1000000, sa[1]), (3000000, sa[2]), (3001000, cn.pkt(True, "A")),
         (3002000, cn.pkt(True, "PA", b"q" * 100)), (3003000, cn.pkt(False, "PA", b"r" * 200))]
    r += close(cn, 3004000)
    return r


def icmp_cut():
    """Captured with a 96-byte snaplen: three IPv4 and two IPv6 echo exchanges with
    1000 data bytes each, so every packet is cut. Zeek analyzes them but conn.log does
    not count them; FlowMeter counts every packet, with 1000 payload bytes, and reports
    them all as not in conn.log."""
    r = []
    for k in range(3):
        t = k * 1000000
        r.append((t, Ether(src=MAC_C, dst=MAC_S) / IP(src="192.0.2.150", dst="192.0.2.151") / ICMP(type=8, id=1, seq=k + 1) / Raw(b"p" * 1000)))
        r.append((t + 1000, Ether(src=MAC_C, dst=MAC_S) / IP(src="192.0.2.151", dst="192.0.2.150") / ICMP(type=0, id=1, seq=k + 1) / Raw(b"p" * 1000)))
    for k in range(2):
        t = 10000000 + k * 1000000
        r.append((t, Ether(src=MAC_C, dst=MAC_S) / IPv6(src="2001:db8::150:1", dst="2001:db8::150:2") / ICMPv6EchoRequest(id=1, seq=k + 1, data=b"p" * 1000)))
        r.append((t + 1000, Ether(src=MAC_C, dst=MAC_S) / IPv6(src="2001:db8::150:2", dst="2001:db8::150:1") / ICMPv6EchoReply(id=1, seq=k + 1, data=b"p" * 1000)))
    return r


TRACES = {
    "ecn-handshake.pcap": (ecn_handshake, 65535),
    "ipv6-ext-headers.pcap": (ipv6_ext_headers, 65535),
    "bulk.pcap": (bulk, 65535),
    "same-host.pcap": (same_host, 65535),
    "flip.pcap": (flip, 65535),
    "truncated.pcap": (truncated, 96),
    "icmp-short.pcap": (icmp_short, 65535),
    "timing.pcap": (timing, 65535),
    "active-zero.pcap": (active_zero, 65535),
    "ip-length-zero.pcap": (ip_length_zero, 65535),
    "trailer.pcap": (trailer, 96),
    "tcp-header-bad.pcap": (tcp_header_bad, 65535),
    "same-host-icmp.pcap": (same_host_icmp, 65535),
    "out-of-order.pcap": (out_of_order, 65535),
    "interleaved.pcap": (interleaved, 65535),
    "late-last.pcap": (late_last, 65535),
    "stamped-ahead.pcap": (stamped_ahead, 65535),
    "bad-checksum.pcap": (bad_checksum, 65535),
    "flip-retransmit.pcap": (flip_retransmit, 65535),
    "icmp-cut.pcap": (icmp_cut, 96),
}


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    os.makedirs(out, exist_ok=True)
    for name, (fn, snaplen) in TRACES.items():
        write_pcap(os.path.join(out, name), fn(), snaplen)
        print(name)


if __name__ == "__main__":
    main()
