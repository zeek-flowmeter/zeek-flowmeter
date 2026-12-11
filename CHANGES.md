# Changes

## 1.1.1 (2026-12-11)

The columns are unchanged. Their values change for the connections each fix
below describes, so features computed with earlier versions differ from this
version's for those connections.

### Fixes

- A packet was timed by Zeek's network time, which is the latest time of any
  packet so far: Zeek never sets it back. A packet stamped earlier than a
  packet of another connection that came before it in the capture took that
  connection's time, although its own connection's packets were in time
  order. It now takes its own timestamp. Within a connection, time still never
  goes back, as before. This shows in captures merged from several links or
  interfaces, where packets of different connections are slightly out of time
  order. Affected, for those connections: `flow_duration`, `*_iat.*`,
  `active.*`, `idle.*`, `*_subflow_*`, the bulk columns and the per-second
  rates. (#11, Pekka Pietikäinen)
- A run of packets between idle periods that all had the same timestamp
  counted as an active period of 0. Like a single packet, such a run now has
  no active period, as in CICFlowMeter. Affected: `active.*`, for
  connections with such a run.

### Other changes

- The README notes that CICFlowMeter leaves out each flow's last active
  period, which FlowMeter counts.

## 1.1.0 (2026-12-08)

Two columns are added at the end of `flowmeter.log`; the others are
unchanged. Their values change for the connections each fix below describes,
so features computed with earlier versions differ from this version's for
those connections.

### Fixes

- `flow_CWR_flag_count` and `flow_ECE_flag_count` were swapped. This shows
  wherever the two counts differ, as in every ECN negotiation. (#5, Pekka
  Pietikäinen)
- IPv6 extension headers (Hop-by-Hop, Destination Options, Routing, ...) were
  counted as payload, 8 bytes or more per packet. Affected: the payload
  columns, `payload_bytes_per_second`, `*_subflow_bytes` and the bulk
  columns, for IPv6 packets with extension headers. (#5, Pekka Pietikäinen)
- The parameters could not be redefined: `redef FlowMeter::bulk_min_length`
  and the others failed with "identifier is not exported". The README's
  example also used `redefine`, which is not Zeek syntax. (#2)
- Bulk transmissions (`*_bulk_bytes`, `*_bulk_packets`, `*_bulk_rate`):
  - A bulk transmission ended by a data packet from the other side was
    counted a second time when the connection ended, if no further data
    packet came from its side.
  - When the responder sent a connection's first data packet, it continued a
    bulk transmission that had not started, and the time since the
    responder's previous packet was added to the duration.
  - Gaps were measured from the previous packet of the same side, data or
    not, instead of the previous data packet as documented: pure ACKs in
    between shortened gaps and durations.
- Directions (every `fwd_*` and `bwd_*` column, and `down_up_ratio`):
  - In a connection between two ports of the same host, every packet was
    counted as forward.
  - When Zeek flipped a connection's originator and responder after its
    first packets, as when a capture starts at a SYN-ACK, the packets before
    the flip stayed on the wrong side.
  - In an ICMP exchange between a host and itself, every packet was counted
    as forward. ICMP endpoints are now told apart by message type, as Zeek
    does.
- Packets that the capture cut short (a capture with a snaplen) had no TCP or
  UDP header in Zeek's packet record: their flags, windows and header sizes
  were missing, and their headers were counted as payload. The headers are
  now read from the captured bytes, behind any link-layer header or frame
  trailer. Affected: flag counts, header sizes, payload columns, data packet
  counts, windows and bulk columns, for truncated TCP and UDP packets.
- Packets with an IP length of 0, as captures on a host with segmentation
  offload show large segments, were counted with no payload, flags or
  header. Their length is now taken from the capture, as Zeek does for IPv4.
  Affected: the same columns as for cut packets.
- `flow_duration` was Zeek's connection duration, which leaves out the final
  ACK of a closed TCP connection and is negative when a timestamp goes back
  in time. It is now the time from the first to the last packet, by
  network time. This changes `flow_duration` and the per-second rates of
  most TCP connections slightly.
- ICMPv4 packets with fewer than 20 data bytes, such as most scanner echo
  requests, had their 8-byte ICMP header counted as payload.
- `*_header_size_min` ignored 0-byte headers (malformed TCP headers).
- The script kept one entry per connection that it never deleted, so its
  memory grew for the whole run.

### Other changes

- New columns `fwd_pkts_not_in_conn` and `bwd_pkts_not_in_conn`: the packets
  FlowMeter counts but `conn.log` leaves out, such as packets Zeek's analysis
  rejected (invalid checksums without `-C`, malformed headers) and ICMP
  packets the capture cut short. Subtracting them from `fwd_pkts_tot` and
  `bwd_pkts_tot` gives `conn.log`'s packet counts.
- A connection's state is kept on the connection record and its statistics
  as running values, so a connection's memory no longer grows with its
  packets. On a trace of 1.8 million packets, the time FlowMeter adds to
  Zeek's went from 26 s to 16 s.
- Tests: a btest suite with synthetic traces, run by `zkg` when installing.
- Zeek 8.0.5 or later is required; FlowMeter is tested with Zeek 8.0 and 9.0.
  Earlier 8.0 releases miscount `conn.log`'s packets when Zeek flips a TCP
  connection's originator and responder.
- The README describes installation with `zkg` (#4), configuration, and the
  definitions of the features, including that a row is one Zeek connection
  and connections are not split by time (#2).

## Earlier versions

No earlier version was tagged. The code before 1.1.0 is commit 047f297.
