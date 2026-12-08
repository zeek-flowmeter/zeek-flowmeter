# @TEST-DOC: A connection between two ports of one host: the client port sends 5 packets with 100 payload bytes, the server port 3 packets with 200.
# @TEST-EXEC: zeek -D -C -r $TRACES/same-host.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_pkts_tot bwd_pkts_tot fwd_data_pkts_tot bwd_data_pkts_tot fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_PSH_flag_count bwd_PSH_flag_count fwd_init_window_size bwd_init_window_size > output
# @TEST-EXEC: btest-diff output
