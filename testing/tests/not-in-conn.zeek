# @TEST-DOC: Packets FlowMeter counts but conn.log does not. Without -C, Zeek rejects one data packet with an invalid checksum in each direction (1 and 1). With -C: a packet with a TCP data offset of 0 (1 forward); IPv6 segments with a payload length of 0, which Zeek rejects while it takes IPv4's length from the capture (3 forward on IPv6, 0 on IPv4); ICMP packets cut by the snaplen, which conn.log does not count (all of them); a connection Zeek flips after three SYN-ACKs, whose conn.log counts follow the flip (none). Then, on every test trace with and without -C: fwd_pkts_tot minus fwd_pkts_not_in_conn equals conn.log's orig_pkts, and likewise backward.
# @TEST-EXEC: zeek -D -r $TRACES/bad-checksum.pcap $PACKAGE
# @TEST-EXEC: bash counts.sh > output
# @TEST-EXEC: zeek -D -C -r $TRACES/tcp-header-bad.pcap $PACKAGE
# @TEST-EXEC: bash counts.sh >> output
# @TEST-EXEC: zeek -D -C -r $TRACES/ip-length-zero.pcap $PACKAGE
# @TEST-EXEC: bash counts.sh >> output
# @TEST-EXEC: zeek -D -C -r $TRACES/icmp-cut.pcap $PACKAGE
# @TEST-EXEC: bash counts.sh >> output
# @TEST-EXEC: zeek -D -C -r $TRACES/flip-retransmit.pcap $PACKAGE
# @TEST-EXEC: bash counts.sh >> output
# @TEST-EXEC: bash all-traces.sh >> output 2>&1
# @TEST-EXEC: btest-diff output

@TEST-START-FILE counts.sh
# conn.log's packet counts next to FlowMeter's, per connection
fm-cut fwd_pkts_tot bwd_pkts_tot fwd_pkts_not_in_conn bwd_pkts_not_in_conn > fm
zeek-cut proto id.orig_h id.orig_p id.resp_h id.resp_p orig_pkts resp_pkts < conn.log | sort > conn
echo "conn.log: proto orig_h orig_p resp_h resp_p orig_pkts resp_pkts"
cat conn
cat fm
@TEST-END-FILE

@TEST-START-FILE all-traces.sh
for trace in "$TRACES"/*.pcap; do
    for opt in -C ""; do
        rm -rf run && mkdir run
        # without -C, Zeek warns about invalid checksums on some traces
        ( cd run && zeek -D $opt -r "$trace" "$PACKAGE" 2>/dev/null )
        # uid, orig_pkts, resp_pkts, fwd_pkts_tot, fwd_pkts_not_in_conn, bwd_pkts_tot, bwd_pkts_not_in_conn
        wrong=$(join -t $'\t' <(zeek-cut uid orig_pkts resp_pkts < run/conn.log | sort) \
                    <(zeek-cut uid fwd_pkts_tot fwd_pkts_not_in_conn bwd_pkts_tot bwd_pkts_not_in_conn < run/flowmeter.log | sort) |
                awk -F'\t' '$4 - $5 != $2 || $6 - $7 != $3 { n++ } END { print n + 0 }')
        echo "$(basename "$trace") ${opt:-checksums}: ${wrong} rows differ from conn.log"
    done
done
@TEST-END-FILE
