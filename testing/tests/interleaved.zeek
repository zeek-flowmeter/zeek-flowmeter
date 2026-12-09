# @TEST-DOC: A packet stamped earlier than another connection's packet keeps its own time: connection 192.0.2.160 has gaps of 5 and 15 ms and lasts 20 ms, although Zeek's network time is 10 ms when its second packet arrives.
# @TEST-EXEC: zeek -D -C -r $TRACES/interleaved.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration fwd_pkts_tot flow_iat.min flow_iat.max fwd_iat.min fwd_iat.max active.tot > output
# @TEST-EXEC: btest-diff output
