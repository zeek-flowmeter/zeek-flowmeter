# @TEST-DOC: A 96-byte snaplen with an 8-byte trailer after every frame: the TCP headers are still found, 100 payload bytes forward and 200 backward.
# @TEST-EXEC: zeek -D -C -r $TRACES/trailer.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_header_size_tot bwd_header_size_tot fwd_pkts_payload.tot bwd_pkts_payload.tot flow_SYN_flag_count fwd_PSH_flag_count bwd_PSH_flag_count fwd_init_window_size bwd_init_window_size > output
# @TEST-EXEC: btest-diff output
