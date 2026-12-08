# @TEST-DOC: ECN negotiation: a SYN with ECE and CWR, then a SYN-ACK with ECE, count one CWR and two ECE flags.
# @TEST-EXEC: zeek -D -C -r $TRACES/ecn-handshake.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_SYN_flag_count flow_ACK_flag_count flow_FIN_flag_count flow_CWR_flag_count flow_ECE_flag_count fwd_PSH_flag_count bwd_PSH_flag_count > output
# @TEST-EXEC: btest-diff output
