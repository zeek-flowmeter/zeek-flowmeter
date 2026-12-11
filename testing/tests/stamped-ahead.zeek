# @TEST-DOC: A packet stamped 30 s ahead does not change the times of the connections after it: connection 192.0.2.170 lasts 30 ms, with gaps of 10 and 20 ms, although Zeek's network time stays 30 s ahead.
# @TEST-EXEC: zeek -D -C -r $TRACES/stamped-ahead.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration fwd_pkts_tot flow_iat.min flow_iat.max active.tot > output
# @TEST-EXEC: btest-diff output
