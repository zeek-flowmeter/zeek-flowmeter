# @TEST-DOC: A run of packets that lasts 0, one packet or two with the same timestamp, has no active period: both connections have one active period of 1 s and one idle period of 10 s.
# @TEST-EXEC: zeek -D -C -r $TRACES/active-zero.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_pkts_tot active.min active.max active.tot active.avg active.std idle.tot > output
# @TEST-EXEC: btest-diff output
