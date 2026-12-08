# @TEST-DOC: Echo requests and replies from a host to itself: the 3 requests are forward and the 3 replies backward, as in conn.log.
# @TEST-EXEC: zeek -D -C -r $TRACES/same-host-icmp.pcap $PACKAGE
# @TEST-EXEC: zeek-cut orig_pkts resp_pkts < conn.log > output
# @TEST-EXEC: fm-cut fwd_pkts_tot bwd_pkts_tot fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_header_size_tot bwd_header_size_tot >> output
# @TEST-EXEC: btest-diff output
