# @TEST-DOC: A connection's last packet stamped earlier than another connection's packet before it ends the flow at its own time: connection 192.0.2.164 lasts 5 ms, as in conn.log, although Zeek's network time is 10 ms when its last packet arrives.
# @TEST-EXEC: zeek -D -C -r $TRACES/late-last.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration fwd_pkts_tot flow_iat.max flow_pkts_per_sec > output
# @TEST-EXEC: zeek-cut id.orig_h duration < conn.log | sort >> output
# @TEST-EXEC: btest-diff output
