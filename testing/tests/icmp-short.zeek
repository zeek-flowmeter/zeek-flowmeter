# @TEST-DOC: ICMP echoes with 0, 4 and 56 data bytes (IPv4) and 0 and 56 (IPv6): the 8-byte ICMP header is header, the data is payload.
# @TEST-EXEC: zeek -D -C -r $TRACES/icmp-short.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_header_size_tot bwd_header_size_tot fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_data_pkts_tot bwd_data_pkts_tot > output
# @TEST-EXEC: btest-diff output
