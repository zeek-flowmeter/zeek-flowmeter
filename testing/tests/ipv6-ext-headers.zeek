# @TEST-DOC: IPv6 extension headers are not payload: every connection carries 100 bytes forward and 200 backward, behind no header, Destination Options, Hop-by-Hop, both, a Segment Routing header, an atomic fragment, and UDP behind Destination Options.
# @TEST-EXEC: zeek -D -C -r $TRACES/ipv6-ext-headers.pcap $PACKAGE
# @TEST-EXEC: fm-cut fwd_pkts_payload.tot bwd_pkts_payload.tot fwd_header_size_tot bwd_header_size_tot > output
# @TEST-EXEC: btest-diff output
