# @TEST-DOC: UDP packets at 0, 0.5, 2.0, 8.0 and 8.2 s: three subflows, one idle period of 6 s, active periods of 2.0 and 0.2 s.
# @TEST-EXEC: zeek -D -C -r $TRACES/timing.pcap $PACKAGE
# @TEST-EXEC: fm-cut flow_duration fwd_subflow_pkts bwd_subflow_pkts flow_iat.tot flow_iat.min flow_iat.max active.tot active.min active.max idle.tot idle.min idle.max > output
# @TEST-EXEC: btest-diff output
