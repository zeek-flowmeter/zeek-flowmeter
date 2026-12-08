# @TEST-DOC: Segmentation offload: the client's three 1000-byte segments have an IP length of 0 (IPv4) or a payload length of 0 (IPv6). The lengths come from the capture: 3000 bytes forward, 200 backward, three forward PSH flags.
# @TEST-EXEC: zeek -D -C -r $TRACES/ip-length-zero.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_data_pkts_tot fwd_header_size_tot bwd_header_size_tot fwd_PSH_flag_count flow_ACK_flag_count > output
# @TEST-EXEC: btest-diff output
