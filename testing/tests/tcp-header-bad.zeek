# @TEST-DOC: Bad TCP headers. A data packet cut inside its TCP header is dropped by Zeek: neither conn.log nor flowmeter.log counts it. A data packet with a TCP data offset of 0 is rejected by Zeek's TCP analysis, so conn.log does not count it, but FlowMeter counts every packet Zeek assigns to the connection (5 forward packets against conn.log's 4). Its header is 0 bytes, so the forward header minimum is 0, and its 20 header bytes count as payload.
# @TEST-EXEC: zeek -D -C -r $TRACES/tcp-header-bad.pcap $PACKAGE
# @TEST-EXEC: zeek-cut orig_pkts resp_pkts < conn.log > output
# @TEST-EXEC: fm-cut fwd_pkts_tot bwd_pkts_tot fwd_header_size_tot fwd_header_size_min fwd_header_size_max fwd_pkts_payload.tot >> output
# @TEST-EXEC: btest-diff output
