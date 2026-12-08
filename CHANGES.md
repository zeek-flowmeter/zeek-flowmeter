# Changes

## 1.1.0 (unreleased)

The columns of `flowmeter.log` are unchanged. Their values change for the
connections each fix below describes, so features computed with earlier
versions differ from this version's for those connections.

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
- Packets that the capture cut short (a capture with a snaplen) had no TCP or
  UDP header in Zeek's packet record: their flags, windows and header sizes
  were missing, and their headers were counted as payload. The headers are
  now read from the captured bytes. Affected: flag counts, header sizes,
  payload columns, data packet counts, windows and bulk columns, for
  truncated TCP and UDP packets.
- ICMPv4 packets with fewer than 20 data bytes, such as most scanner echo
  requests, had their 8-byte ICMP header counted as payload.
- The script kept one entry per connection that it never deleted, so its
  memory grew for the whole run.

### Other changes

- A connection's state is kept on the connection record and its statistics
  as running values, so a connection's memory no longer grows with its
  packets. On a trace of 1.8 million packets, the time FlowMeter adds to
  Zeek's went from 26 s to 15 s.
- Tests: a btest suite with synthetic traces, run by `zkg` when installing.
- Zeek 8.0 or later is required; FlowMeter is tested with Zeek 8.0 and 9.0.
- The README describes installation with `zkg` (#4), configuration, and the
  definitions of the features, including that a row is one Zeek connection
  and connections are not split by time (#2).

## Earlier versions

No earlier version was tagged. The code before 1.1.0 is commit 047f297.
