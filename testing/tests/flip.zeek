# @TEST-DOC: The capture starts at a SYN-ACK and Zeek flips the roles when the client's ACK arrives (history ^h). Directions follow the final roles: the client sends 4 packets with 100 payload bytes, the server 3 with 200, including the SYN-ACK.
# @TEST-EXEC: zeek -D -C -r $TRACES/flip.pcap $PACKAGE
# @TEST-EXEC: zeek-cut history < conn.log > output
# @TEST-EXEC: fm-cut fwd_pkts_tot bwd_pkts_tot fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_header_size_tot bwd_header_size_tot fwd_init_window_size bwd_init_window_size >> output
# @TEST-EXEC: btest-diff output
