# Zeek FlowMeter

FlowMeter computes flow features for every connection Zeek tracks and writes them to `flowmeter.log`. It started as a port of [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) to Zeek: some features were added and some duplicates removed.

The features cover layer 3 and 4: packet counts and sizes, header and payload sizes, inter-arrival times, TCP flags, subflows, bulk transmissions, active and idle periods, and TCP windows. They suit traffic classification models that do not inspect payloads.

Zeek identifies the flows, so FlowMeter covers everything Zeek tracks: IPv4 and IPv6, TCP, UDP, ICMP and other IP protocols, and the inner connections of tunnels Zeek decapsulates. `flowmeter.log` has one row per `conn.log` row, keyed by `uid`, so it joins with `conn.log` and every other Zeek log.

## Install

FlowMeter needs Zeek 8.0.5 or later; it is tested with Zeek 8.0 and 9.0. Earlier 8.0 releases miscount `conn.log`'s packets when Zeek flips a TCP connection's originator and responder, and `fwd_pkts_not_in_conn` and `bwd_pkts_not_in_conn` with them.

### Zeek package manager

FlowMeter is in Zeek's package source:

    zkg install zeek-flowmeter

`zkg` checks the Zeek version and runs the package's tests before installing it.

To install from a local clone, clone the repository anywhere except Zeek's site directory (`zeek-config --site_dir`) and give `zkg` its path:

    git clone https://github.com/zeek-flowmeter/zeek-flowmeter
    zkg install ./zeek-flowmeter

`zkg` links each installed package into the site directory under the package's name, so a clone of the same name there makes the installation fail with a `File exists` error.

### Manual

Copy the `scripts` directory into Zeek's site directory as `flowmeter`:

    cp -r zeek-flowmeter/scripts "$(zeek-config --site_dir)/flowmeter"

## Run

Analyze a capture:

    zeek -r trace.pcap flowmeter

To run FlowMeter with your site configuration, add `@load flowmeter` to `local.zeek` (in `zeek-config --site_dir`) and run:

    zeek -r trace.pcap local

Captures taken on a sending host often have invalid checksums because of checksum offloading, and IPv4 lengths of 0 because of segmentation offload. Zeek analyzes such packets only with `-C`, so add it for these captures. See [Packets](#packets) for how FlowMeter counts packets that Zeek rejects.

For large captures, Zeek's script optimizer (`zeek -O ZAM ...`) halves the time FlowMeter adds to Zeek's, at the cost of a longer start and more memory (see [Performance](#performance)).

## Configure

The parameters are redefined in `local.zeek`, or in any script loaded after FlowMeter:

    @load flowmeter

    # count a bulk transmission from 3 data packets on
    redef FlowMeter::bulk_min_length = 3;

| Parameter | Default | Meaning |
| --- | --- | --- |
| `FlowMeter::subflow_max_iat` | 1 sec | A gap between two packets longer than this starts a new subflow. |
| `FlowMeter::active_timeout` | 5 sec | A gap between two packets longer than this is an idle period; shorter gaps belong to active periods. |
| `FlowMeter::bulk_timeout` | 1 sec | Two data packets of a bulk transmission are less than this apart. |
| `FlowMeter::bulk_min_length` | 5 | A bulk transmission has at least this many data packets. |

None of these parameters splits a connection: see [Flows](#flows).

## Definitions

### Flows

A flow is a connection as Zeek tracks it, and `flowmeter.log` has one row per connection, written when Zeek removes the connection. FlowMeter does not split long connections into several rows by time, as CICFlowMeter's flow timeout does. When a connection ends follows from Zeek: TCP connections end after their FIN or RST exchange, and every connection ends after a period of inactivity (`tcp_inactivity_timeout`, `udp_inactivity_timeout`, `icmp_inactivity_timeout`; see Zeek's documentation). `active_timeout` divides a connection's time into active and idle periods, but does not end the connection.

### Packets

FlowMeter counts every packet Zeek assigns to a connection. `conn.log`'s packet counts (`orig_pkts` and `resp_pkts`) leave some of them out:

- packets that Zeek's protocol analysis rejects: packets with invalid checksums when Zeek checks them (without `-C`), and packets with malformed headers, such as a TCP data offset below 5, TCP options that the capture cut short, or a TCP segment over IPv6 with a payload length of 0;
- ICMP packets that the capture cut short;
- the packets after Zeek stops analyzing a connection, as it does for GridFTP data channels.

`fwd_pkts_not_in_conn` and `bwd_pkts_not_in_conn` count them per direction, so `fwd_pkts_tot` minus `fwd_pkts_not_in_conn` equals `conn.log`'s `orig_pkts`, and likewise backward. Packets Zeek drops before assigning them to a connection are in neither log: packets cut short inside the first 20 bytes of their TCP header, cut packets inside IP-in-IP and GRE tunnels, and, without `-C`, IPv4 packets with a length of 0.

### Directions

Forward is the originator's side and backward the responder's, as in `conn.log`. Zeek can flip the originator and responder after the first packets, for example when a capture starts at a SYN-ACK. FlowMeter assigns packets to the two endpoints by address and by port (TCP and UDP) or message type (ICMP, which Zeek uses as ports), and maps the endpoints to directions by the final roles.

### Headers and payloads

The header size of a packet is its transport header: the TCP header with its options (as its data offset gives it), 8 bytes for UDP and for ICMP, and 0 for other protocols, but no more than the IP payload, which a malformed data offset can exceed. The payload size is the IP payload without the transport header, where the IP payload excludes the IP header and IPv6 extension headers. A data packet is a packet with a payload size above 0.

Both sizes come from the IP and transport headers, so they are right for packets that the capture cut short (a capture with a snaplen): when Zeek does not provide the transport header, it is read from the captured bytes, behind any link-layer header or frame trailer. When the IP header gives a length of 0, as captures on a host with segmentation offload show large segments, the length is taken from the capture. Zeek does the same for IPv4 (with `-C`), but rejects such TCP segments over IPv6, so `conn.log` leaves them out (see [Packets](#packets)).

### Times

Times come from the packet timestamps but never go backwards within a connection: a packet with an earlier timestamp than the connection's packet before it counts as arriving at the same time. `flow_duration` is the time from the first to the last packet, in seconds. It can differ from `conn.log`'s duration, which ends at the second FIN of a TCP connection and follows the raw timestamps. Inter-arrival times, active and idle periods are in microseconds; they come from double-precision timestamps, accurate to about 0.2 µs.

### Statistics

The `.min`, `.max`, `.tot`, `.avg` and `.std` columns are the minimum, maximum, total, mean and sample standard deviation (divided by n - 1) of a series of values. All are 0 for an empty series, and `.std` is 0 for a single value.

### Subflows

A subflow is a run of packets with gaps of at most `subflow_max_iat`; a longer gap starts the next subflow.

### Bulk transmissions

A bulk transmission is a run of at least `bulk_min_length` data packets from one side, each less than `bulk_timeout` after the previous one, with no data packet from the other side in between. Packets without payload do not interrupt it. Its duration is the time from its first to its last data packet.

### Active and idle periods

A gap of more than `active_timeout` between two packets is an idle period. Each run of packets between idle periods is an active period, lasting from its first to its last packet; a run that lasts 0, as a single packet or packets with the same timestamp do, has no active period. A connection without such gaps has one active period lasting its whole duration. Unlike FlowMeter, CICFlowMeter leaves out each flow's last active period, as the call that would add it is commented out in its code, so it reports no active period for a flow without idle periods.

## flowmeter.log

| Feature | Description | In CICFlowMeter |
| --- | --- | --- |
| uid | Zeek's connection uid, as in `conn.log` | No |
| flow_duration | Time from the first to the last packet, in seconds (0 for a single packet) | Yes |
| fwd_pkts_tot | Packets sent forward | Yes |
| bwd_pkts_tot | Packets sent backward | Yes |
| fwd_data_pkts_tot | Data packets sent forward | Yes |
| bwd_data_pkts_tot | Data packets sent backward | No |
| fwd_pkts_per_sec | Forward packets per second of `flow_duration` (0 if it is 0) | Yes |
| bwd_pkts_per_sec | Backward packets per second of `flow_duration` (0 if it is 0) | Yes |
| flow_pkts_per_sec | Packets per second of `flow_duration` (0 if it is 0) | Yes |
| down_up_ratio | Backward packets divided by forward packets (0 if there are no forward packets) | Yes |
| fwd_header_size_tot | Total header bytes of the forward packets | Yes |
| fwd_header_size_min | Smallest header of a forward packet, in bytes | Yes |
| fwd_header_size_max | Largest header of a forward packet, in bytes | No |
| bwd_header_size_tot | Total header bytes of the backward packets | Yes |
| bwd_header_size_min | Smallest header of a backward packet, in bytes | No |
| bwd_header_size_max | Largest header of a backward packet, in bytes | No |
| flow_FIN_flag_count | Packets with the FIN flag, both directions (0 for protocols other than TCP, as for every flag count) | Yes |
| flow_SYN_flag_count | Packets with the SYN flag, both directions | Yes |
| flow_RST_flag_count | Packets with the RST flag, both directions | Yes |
| fwd_PSH_flag_count | Forward packets with the PSH flag | Yes |
| bwd_PSH_flag_count | Backward packets with the PSH flag | Yes |
| flow_ACK_flag_count | Packets with the ACK flag, both directions | Yes |
| fwd_URG_flag_count | Forward packets with the URG flag | Yes |
| bwd_URG_flag_count | Backward packets with the URG flag | Yes |
| flow_CWR_flag_count | Packets with the CWR flag, both directions | Yes |
| flow_ECE_flag_count | Packets with the ECE flag, both directions | Yes |
| fwd_pkts_payload.min, .max, .tot, .avg, .std | Statistics of the payload sizes of the forward packets, in bytes | Yes |
| bwd_pkts_payload.min, .max, .tot, .avg, .std | Statistics of the payload sizes of the backward packets, in bytes | Yes |
| flow_pkts_payload.min, .max, .tot, .avg, .std | Statistics of the payload sizes of all packets, in bytes (no `.tot` in CICFlowMeter) | Yes |
| fwd_iat.min, .max, .tot, .avg, .std | Statistics of the inter-arrival times between consecutive forward packets, in microseconds | Yes |
| bwd_iat.min, .max, .tot, .avg, .std | Statistics of the inter-arrival times between consecutive backward packets, in microseconds | Yes |
| flow_iat.min, .max, .tot, .avg, .std | Statistics of the inter-arrival times between consecutive packets, in microseconds (no `.tot` in CICFlowMeter) | Yes |
| payload_bytes_per_second | Payload bytes per second of `flow_duration` (0 if it is 0) | Yes |
| fwd_subflow_pkts | Forward packets per subflow | Yes |
| bwd_subflow_pkts | Backward packets per subflow | Yes |
| fwd_subflow_bytes | Forward payload bytes per subflow | Yes |
| bwd_subflow_bytes | Backward payload bytes per subflow | Yes |
| fwd_bulk_bytes | Payload bytes per forward bulk transmission | Yes |
| bwd_bulk_bytes | Payload bytes per backward bulk transmission | Yes |
| fwd_bulk_packets | Data packets per forward bulk transmission | Yes |
| bwd_bulk_packets | Data packets per backward bulk transmission | Yes |
| fwd_bulk_rate | Payload bytes of the forward bulk transmissions per second of their total duration (0 if it is 0) | Yes |
| bwd_bulk_rate | Payload bytes of the backward bulk transmissions per second of their total duration (0 if it is 0) | Yes |
| active.min, .max, .tot, .avg, .std | Statistics of the active periods, in microseconds (no `.tot` in CICFlowMeter, which also leaves out the last active period) | Yes |
| idle.min, .max, .tot, .avg, .std | Statistics of the idle periods, in microseconds (no `.tot` in CICFlowMeter) | Yes |
| fwd_init_window_size | TCP window of the first forward packet, as in the header (the window scale option is not applied) | Yes |
| bwd_init_window_size | TCP window of the first backward packet, as in the header | Yes |
| fwd_last_window_size | TCP window of the last forward packet, as in the header | No |
| bwd_last_window_size | TCP window of the last backward packet, as in the header | No |
| fwd_pkts_not_in_conn | Forward packets that `conn.log`'s `orig_pkts` leaves out, such as packets Zeek's analysis rejected (see [Packets](#packets); unset if Zeek does not count packets) | No |
| bwd_pkts_not_in_conn | Backward packets that `conn.log`'s `resp_pkts` leaves out | No |

## Performance

FlowMeter handles every packet in Zeek's script language, so it adds to Zeek's own run time. On a trace of 1.8 million packets in 27,600 connections, on one core:

| | Run time | Memory |
| --- | --- | --- |
| Zeek alone | 4.9 s | 156 MB |
| Zeek with FlowMeter | 21 s | 157 MB |
| Zeek with FlowMeter, `-O ZAM` | 12 s | 306 MB |

FlowMeter's memory per connection does not grow with the connection's packets. Zeek processes packets on one core; a [Zeek cluster](https://docs.zeek.org/en/current/cluster-setup.html) spreads connections over several.

For higher volumes, see [Related work](#related-work).

## Tests

The tests use [btest](https://github.com/zeek/btest), which comes with Zeek, and small synthetic traces in `testing/Traces` (`generate.py` there makes them and says what each contains):

    cd testing && btest

## Related work

- FlowMeter started with the research in N. Känzig, R. Meier, L. Gambazzi, V. Lenders and L. Vanbever, "Machine Learning-based Detection of C&C Channels with a Focus on the Locked Shields Cyber Defense Exercise", 11th International Conference on Cyber Conflict (CyCon), 2019, [doi:10.23919/CYCON.2019.8756814](https://doi.org/10.23919/CYCON.2019.8756814).
- [CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter) is the Java tool FlowMeter started as a port of. The `flowmeter.log` table marks which features it has.
- [Flow::Meter](https://github.com/ouspg/zeek-flowmeter-native), by Pekka Pietikäinen, computes the same features as a compiled Zeek plugin, with a profile that follows FlowMeter's definitions and a smaller overhead, for higher volumes. FlowMeter's output is compared with it.
- [flowlint](https://github.com/ouspg/flowlint) audits a flow dataset from its feature table alone: which extractor wrote it, which capture and extractor faults affected it, and what was done to the file afterwards. It reads FlowMeter's output joined to `conn.log`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Zeek FlowMeter is released under the [MIT License](https://opensource.org/licenses/MIT).
