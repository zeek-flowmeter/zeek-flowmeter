# @TEST-DOC: flow_duration is the time from the first to the last packet: for the ECN handshake it includes the final ACK (7 ms), and with a timestamp that goes back in time it is 0.1 s, never negative.
# @TEST-EXEC: zeek -D -C -r $TRACES/ecn-handshake.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration flow_iat.tot active.tot flow_pkts_per_sec > output
# @TEST-EXEC: zeek -D -C -r $TRACES/out-of-order.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration flow_iat.tot fwd_iat.tot flow_pkts_per_sec >> output
# @TEST-EXEC: btest-diff output
