# @TEST-DOC: flowmeter.log has exactly one row for each conn.log row, on every test trace.
# @TEST-EXEC: bash %INPUT > output 2>&1
# @TEST-EXEC: btest-diff output

for trace in "$TRACES"/*.pcap; do
    rm -rf run && mkdir run
    ( cd run && zeek -D -C -r "$trace" "$PACKAGE" )
    if cmp -s <(zeek-cut uid < run/conn.log | sort) <(zeek-cut uid < run/flowmeter.log | sort); then
        echo "$(basename "$trace") ok"
    else
        echo "$(basename "$trace") rows differ"
    fi
done
