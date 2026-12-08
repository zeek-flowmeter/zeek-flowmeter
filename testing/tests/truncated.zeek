# @TEST-DOC: A capture with a 96-byte snaplen: transport headers are complete, payloads are cut. Headers, flags and windows come from the headers; payload sizes from the IP length.
# @TEST-EXEC: zeek -D -C -r $TRACES/truncated.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_header_size_tot bwd_header_size_tot fwd_pkts_payload.tot bwd_pkts_payload.tot flow_ACK_flag_count flow_CWR_flag_count flow_ECE_flag_count fwd_PSH_flag_count bwd_PSH_flag_count fwd_init_window_size bwd_init_window_size > output
# @TEST-EXEC: btest-diff output
