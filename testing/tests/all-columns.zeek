# @TEST-DOC: Every column of flowmeter.log for a bulk transfer, an ECN handshake and a UDP flow with idle periods, to catch any change in the output.
# @TEST-EXEC: zeek -D -C -r $TRACES/bulk.pcap $PACKAGE && mv flowmeter.log bulk.log
# @TEST-EXEC: zeek -D -C -r $TRACES/ecn-handshake.pcap $PACKAGE && mv flowmeter.log ecn-handshake.log
# @TEST-EXEC: zeek -D -C -r $TRACES/timing.pcap $PACKAGE && mv flowmeter.log timing.log
# @TEST-EXEC: btest-diff bulk.log
# @TEST-EXEC: btest-diff ecn-handshake.log
# @TEST-EXEC: btest-diff timing.log
