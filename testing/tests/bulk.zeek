# @TEST-DOC: Bulk transfers. 192.0.2.10: server bulks of 10 and 5 packets, 7.5 packets per bulk. 192.0.2.11: the server speaks first, one bulk of 5 packets over 40 ms. 192.0.2.12: client data packets 1.5 s apart with pure ACKs in between, no bulk.
# @TEST-EXEC: zeek -D -C -r $TRACES/bulk.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_bulk_packets fwd_bulk_bytes fwd_bulk_rate bwd_bulk_packets bwd_bulk_bytes bwd_bulk_rate > output
# @TEST-EXEC: btest-diff output
