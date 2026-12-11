##! FlowMeter: flow features for every connection Zeek tracks (packet counts and
##! sizes, inter-arrival times, TCP flags, subflows, bulk transmissions, active and
##! idle periods), written to flowmeter.log with one row per conn.log row, keyed by uid.

module FlowMeter;

export {
    ## The flowmeter.log stream.
    redef enum Log::ID += { LOG };

    ## The maximal inter-arrival time between two packets of a subflow; a longer gap
    ## starts a new subflow.
    const subflow_max_iat = 1 sec &redef;

    ## The maximal inter-arrival time between two packets of an active period; a longer
    ## gap is an idle period.
    const active_timeout = 5 sec &redef;

    ## The maximal inter-arrival time between two data packets of a bulk transmission.
    const bulk_timeout = 1 sec &redef;

    ## The minimal number of data packets in a bulk transmission.
    const bulk_min_length = 5 &redef;

    ## Statistics of a series of values: minimum, maximum, total, mean and sample
    ## standard deviation (n - 1). All are 0 for an empty series.
    type statistics_info: record {
        min: double &log;
        max: double &log;
        tot: double &log;
        avg: double &log;
        std: double &log;
    };

    ## The columns of flowmeter.log, one row per connection. The README defines
    ## each column; fwd is the originator's side and bwd the responder's.
    type Features: record {
        uid:               string  &log;
        flow_duration:     interval &log;
        fwd_pkts_tot:      count &log;
        bwd_pkts_tot:      count &log;
        fwd_data_pkts_tot: count &log;
        bwd_data_pkts_tot: count &log;
        fwd_pkts_per_sec:  double &log;
        bwd_pkts_per_sec:  double &log;
        flow_pkts_per_sec: double &log;
        down_up_ratio:     double &log;
        fwd_header_size_tot:    count &log;
        fwd_header_size_min:    count &log;
        fwd_header_size_max:    count &log;
        bwd_header_size_tot:    count &log;
        bwd_header_size_min:    count &log;
        bwd_header_size_max:    count &log;
        flow_FIN_flag_count:    count &log;
        flow_SYN_flag_count:    count &log;
        flow_RST_flag_count:    count &log;
        fwd_PSH_flag_count:    count &log;
        bwd_PSH_flag_count:    count &log;
        flow_ACK_flag_count:    count &log;
        fwd_URG_flag_count:    count &log;
        bwd_URG_flag_count:    count &log;
        flow_CWR_flag_count:    count &log;
        flow_ECE_flag_count:    count &log;
        fwd_pkts_payload:  FlowMeter::statistics_info &log;
        bwd_pkts_payload:  FlowMeter::statistics_info &log;
        flow_pkts_payload: FlowMeter::statistics_info &log;
        fwd_iat:           FlowMeter::statistics_info &log;
        bwd_iat:           FlowMeter::statistics_info &log;
        flow_iat:          FlowMeter::statistics_info &log;
        payload_bytes_per_second:  double &log;
        fwd_subflow_pkts:  double &log;
        bwd_subflow_pkts:  double &log;
        fwd_subflow_bytes: double &log;
        bwd_subflow_bytes: double &log;
        fwd_bulk_bytes:    double &log;
        bwd_bulk_bytes:    double &log;
        fwd_bulk_packets:  double &log;
        bwd_bulk_packets:  double &log;
        fwd_bulk_rate:     double &log;
        bwd_bulk_rate:     double &log;
        active:            FlowMeter::statistics_info &log;
        idle:              FlowMeter::statistics_info &log;
        fwd_init_window_size: count &log;
        bwd_init_window_size: count &log;
        fwd_last_window_size: count &log;
        bwd_last_window_size: count &log;
        ## Forward packets that conn.log's orig_pkts leaves out, such as packets
        ## Zeek's analysis rejected (see the README's Packets section; unset if
        ## Zeek does not count packets).
        fwd_pkts_not_in_conn: count &log &optional;
        ## Backward packets that conn.log's resp_pkts leaves out.
        bwd_pkts_not_in_conn: count &log &optional;
    };
}

# IP protocol numbers
const IPPROTO_ICMP = 1;
const IPPROTO_TCP = 6;
const IPPROTO_UDP = 17;
const IPPROTO_ICMPV6 = 58;

# TCP flag bits
const FIN = 1;
const SYN = 2;
const RST = 4;
const PSH = 8;
const ACK = 16;
const URG = 32;
const ECE = 64;
const CWR = 128;

# Statistics of a series of values, updated value by value so that no series is
# kept in memory: count, sum, minimum, maximum, and mean and sum of squared
# deviations (Welford's method) for the standard deviation.
type Running: record {
    n: count;
    tot: double;
    min: double;
    max: double;
    mean: double;
    m2: double;
};

function new_running(): Running {
    return Running($n=0, $tot=0.0, $min=0.0, $max=0.0, $mean=0.0, $m2=0.0);
}

function add_value(r: Running, x: double) {
    if ( r$n == 0 ) {
        r$min = x;
        r$max = x;
    }
    else {
        if ( x < r$min )
            r$min = x;
        if ( x > r$max )
            r$max = x;
    }
    ++r$n;
    r$tot += x;
    local d = x - r$mean;
    r$mean += d / r$n;
    r$m2 += d * (x - r$mean);
}

# min, max, total, mean and sample standard deviation (n - 1); all 0 for an empty
# series, and a standard deviation of 0 for a single value
function statistics(r: Running): FlowMeter::statistics_info {
    if ( r$n == 0 )
        return FlowMeter::statistics_info($min=0.0, $max=0.0, $tot=0.0, $avg=0.0, $std=0.0);

    return FlowMeter::statistics_info($min=r$min, $max=r$max, $tot=r$tot, $avg=r$tot / r$n,
                                      $std=r$n > 1 ? sqrt(r$m2 / (r$n - 1)) : 0.0);
}

# The state of one direction of a connection.
type Direction: record {
    pkts: count;
    data_pkts: count;
    header_tot: count;
    header_min: count;
    header_max: count;
    psh: count;
    urg: count;
    init_window: count;
    last_window: count;
    # payload bytes per packet
    payload: Running;
    # inter-arrival times in this direction, in microseconds
    iat: Running;
    # time of the last packet and of the last data packet in this direction
    last_time: time &optional;
    last_data_time: time &optional;
    # the possible bulk transmission in progress: packets, bytes, duration in seconds
    run_pkts: count;
    run_bytes: count;
    run_time: double;
    # the bulk transmissions so far: number, packets, bytes, duration in seconds
    bulk_count: count;
    bulk_pkts: count;
    bulk_bytes: count;
    bulk_time: double;
};

function new_direction(): Direction {
    return Direction($pkts=0, $data_pkts=0, $header_tot=0, $header_min=0, $header_max=0,
                     $psh=0, $urg=0, $init_window=0, $last_window=0,
                     $payload=new_running(), $iat=new_running(),
                     $run_pkts=0, $run_bytes=0, $run_time=0.0,
                     $bulk_count=0, $bulk_pkts=0, $bulk_bytes=0, $bulk_time=0.0);
}

# The state of a connection, kept on the connection record while it lives.
#
# Packets are counted per endpoint: a is the sender of the first packet, b the other
# side. Zeek may flip the originator and responder roles after packets were seen,
# so which endpoint is forward is decided when the connection ends, from its final
# roles.
type State: record {
    a: Direction;
    b: Direction;
    # endpoint a: address, and port (TCP, UDP) or message type (ICMP)
    a_addr: addr;
    a_port: count &optional;
    # payload bytes per packet, both directions
    payload: Running;
    # inter-arrival times between packets of either direction, in microseconds
    iat: Running;
    fin: count;
    syn: count;
    rst: count;
    ack: count;
    ece: count;
    cwr: count;
    subflows: count;
    # active periods and idle periods, in microseconds
    active: Running;
    idle: Running;
    # the active period in progress, in microseconds
    active_now: double;
    in_active: bool;
    # the next inter-arrival time below active_timeout starts a new active period
    new_active_phase: bool;
    # whether endpoint a sent the last data packet, unset before the first one
    last_data_a: bool &optional;
    # times of the first and the last packet
    first_time: time;
    last_time: time;
};

function new_state(a_addr: addr, now: time): State {
    return State($a=new_direction(), $b=new_direction(), $a_addr=a_addr,
                 $first_time=now, $last_time=now,
                 $payload=new_running(), $iat=new_running(),
                 $fin=0, $syn=0, $rst=0, $ack=0, $ece=0, $cwr=0, $subflows=1,
                 $active=new_running(), $idle=new_running(), $active_now=0.0, $in_active=F,
                 $new_active_phase=T);
}

# The possible bulk transmission in progress ends: count it if it has enough packets.
function end_bulk(d: Direction) {
    if ( d$run_pkts >= bulk_min_length ) {
        ++d$bulk_count;
        d$bulk_pkts += d$run_pkts;
        d$bulk_bytes += d$run_bytes;
        d$bulk_time += d$run_time;
    }
    d$run_pkts = 0;
    d$run_bytes = 0;
    d$run_time = 0.0;
}

# Start a possible bulk transmission with this data packet.
function start_bulk(d: Direction, data_size: count) {
    d$run_pkts = 1;
    d$run_bytes = data_size;
    d$run_time = 0.0;
}

# The size of the extension headers of an IPv6 packet, which its payload length
# covers along with the transport header and payload.
function ip6_extensions_size(ip6: ip6_hdr): count {
    local size = 0;
    for ( i in ip6$exts ) {
        local e = ip6$exts[i];
        if ( e?$hopopts )
            size += (e$hopopts$len + 1) * 8;
        else if ( e?$dstopts )
            size += (e$dstopts$len + 1) * 8;
        else if ( e?$routing )
            size += (e$routing$len + 1) * 8;
        else if ( e?$fragment )
            size += 8;
        else if ( e?$ah )
            size += (e$ah$len + 2) * 4;
        else if ( e?$mobility )
            size += (e$mobility$len + 1) * 8;
    }
    return size;
}

# The transport protocol of a packet: IPv4's protocol field, or the next header of
# IPv6's last extension header. After an ESP header it is ESP itself (50): what
# follows is encrypted.
function transport_proto(p: pkt_hdr): count {
    if ( p?$ip )
        return p$ip$p;

    local n = |p$ip6$exts|;
    if ( n == 0 )
        return p$ip6$nxt;

    local e = p$ip6$exts[n - 1];
    if ( e?$hopopts )
        return e$hopopts$nxt;
    if ( e?$dstopts )
        return e$dstopts$nxt;
    if ( e?$routing )
        return e$routing$nxt;
    if ( e?$fragment )
        return e$fragment$nxt;
    if ( e?$ah )
        return e$ah$nxt;
    if ( e?$mobility )
        return e$mobility$nxt;
    return e$id;
}

# Transport header fields read from the captured bytes of a packet.
type CapturedHeader: record {
    # source port (TCP and UDP) or message type (ICMP)
    sport: count &optional;
    # TCP header length, flags and window
    hl: count &optional;
    flags: count &optional;
    win: count &optional;
};

# Whether the packet's IP header starts at offset off of the captured frame: the
# version, the addresses and, for IPv4, the protocol there match. Comparing the
# protocol tells an inner header from an outer one with the same addresses.
function ip_header_at(data: string, off: count, p: pkt_hdr): bool {
    if ( p?$ip )
        return |data| >= off + 20 && bytestring_to_count(data[off]) / 16 == 4 &&
               bytestring_to_count(data[off + 9]) == p$ip$p &&
               raw_bytes_to_v4_addr(data[off + 12:off + 16]) == p$ip$src &&
               raw_bytes_to_v4_addr(data[off + 16:off + 20]) == p$ip$dst;

    return |data| >= off + 40 && bytestring_to_count(data[off]) / 16 == 6 &&
           raw_bytes_to_v6_addr(data[off + 8:off + 24]) == p$ip6$src &&
           raw_bytes_to_v6_addr(data[off + 24:off + 40]) == p$ip6$dst;
}

# The farthest into a frame an IP header is looked for: link-layer headers, VLAN
# tags, MPLS labels and tunnel headers before it.
const max_ip_offset = 256;

# The offset of the packet's IP header in the captured frame, or -1. An IP datagram
# of ip_len bytes ends the frame, so it usually starts ip_len bytes before the
# frame's original end. When it does not, because the frame ends with a trailer
# (an Ethernet frame check sequence, a capture device's timestamp) or ip_len is not
# known (0), the header is looked for from the frame's start.
function ip_header_offset(pkt: pcap_packet, p: pkt_hdr, ip_len: count): int {
    if ( ip_len > 0 && pkt$len >= ip_len ) {
        if ( ip_header_at(pkt$data, pkt$len - ip_len, p) )
            return pkt$len - ip_len;
        # the most common trailer: a 4-byte Ethernet frame check sequence
        if ( pkt$len >= ip_len + 4 && ip_header_at(pkt$data, pkt$len - ip_len - 4, p) )
            return pkt$len - ip_len - 4;
    }

    local off = 0;
    while ( off <= max_ip_offset && off < |pkt$data| ) {
        if ( ip_header_at(pkt$data, off, p) )
            return off;
        ++off;
    }
    return -1;
}

# The length of a packet's IP datagram when its IP header gives 0, as captures on a
# host with TCP segmentation offload show large segments: the captured bytes from the
# IP header on, as Zeek does for IPv4 (Zeek rejects such IPv6 TCP segments). 0 if the
# IP header is not found.
function frame_ip_len(p: pkt_hdr): count {
    local pkt = get_current_packet();
    local off = ip_header_offset(pkt, p, 0);
    if ( off < 0 )
        return 0;
    return pkt$caplen - int_to_count(off);
}

# Zeek fills in pkt_hdr's tcp and udp records only when the capture holds the whole
# packet. For a packet cut short by the capture's snaplen, this reads the TCP or UDP
# header from the captured bytes, as far as they hold it. The IP datagram is ip_len
# bytes long, with the transport header l4_off bytes into it.
function captured_header(p: pkt_hdr, proto: count, ip_len: count, l4_off: count): CapturedHeader {
    local h = CapturedHeader();
    local pkt = get_current_packet();
    local data = pkt$data;
    local ip_off = ip_header_offset(pkt, p, ip_len);
    if ( ip_off < 0 )
        return h;

    local l4 = int_to_count(ip_off) + l4_off;
    if ( proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6 ) {
        if ( |data| > l4 )
            h$sport = bytestring_to_count(data[l4]);
        return h;
    }
    if ( |data| >= l4 + 2 )
        h$sport = bytestring_to_count(data[l4:l4 + 2]);
    if ( proto == IPPROTO_TCP && |data| >= l4 + 16 ) {
        h$hl = bytestring_to_count(data[l4 + 12]) / 16 * 4;
        h$flags = bytestring_to_count(data[l4 + 13]);
        h$win = bytestring_to_count(data[l4 + 14:l4 + 16]);
    }
    return h;
}

redef record connection += {
    flowmeter: FlowMeter::State &optional;
};

event zeek_init() &priority=5 {
    Log::create_stream(FlowMeter::LOG, [$columns=Features, $path="flowmeter"]);
}

# update the measures for each new packet
event new_packet(c: connection, p: pkt_hdr) {
    # The packet's own time. network_time() is the latest time of any packet so far,
    # since Zeek never sets it back: a packet stamped earlier than one of another
    # connection would take that connection's time. Within a connection, time still
    # never goes back: a packet stamped earlier than the connection's last one
    # takes that time, so gaps and durations are never negative.
    # get_current_packet_ts() is 0 only when no packet is being processed, which does
    # not happen in this event; network time stands in should that change.
    local now = get_current_packet_ts();
    if ( time_to_double(now) == 0.0 )
        now = network_time();
    if ( c?$flowmeter && now < c$flowmeter$last_time )
        now = c$flowmeter$last_time;

    # the IP datagram's length, where its transport header starts, and its payload:
    # what follows the IP header and, for IPv6, its extension headers
    local ip_len = 0;
    local l4_off = 0;
    if ( p?$ip6 ) {
        l4_off = 40 + ip6_extensions_size(p$ip6);
        ip_len = p$ip6$len > 0 ? 40 + p$ip6$len : frame_ip_len(p);
    }
    else {
        l4_off = p$ip$hl;
        ip_len = p$ip$len > 0 ? p$ip$len : frame_ip_len(p);
    }
    local ip_payload = ip_len > l4_off ? ip_len - l4_off : 0;
    local proto = p?$tcp ? IPPROTO_TCP : ( p?$udp ? IPPROTO_UDP : transport_proto(p) );

    # the transport header: from pkt_hdr, or from the captured bytes when the capture
    # cut the packet short and Zeek left it out of pkt_hdr
    local has_tcp = F;
    local tcp_hl = 0;
    local tcp_flags = 0;
    local tcp_win = 0;
    local has_port = F;
    local sport = 0;
    if ( p?$tcp ) {
        has_tcp = T;
        tcp_hl = p$tcp$hl;
        tcp_flags = p$tcp$flags;
        tcp_win = p$tcp$win;
        has_port = T;
        sport = port_to_count(p$tcp$sport);
    }
    else if ( p?$udp ) {
        has_port = T;
        sport = port_to_count(p$udp$sport);
    }
    else if ( p?$icmp ) {
        has_port = T;
        sport = p$icmp$icmp_type;
    }
    else if ( proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6 ) {
        local h = captured_header(p, proto, ip_len, l4_off);
        if ( h?$sport ) {
            has_port = T;
            sport = h$sport;
        }
        if ( h?$hl ) {
            has_tcp = T;
            tcp_hl = h$hl;
            tcp_flags = h$flags;
            tcp_win = h$win;
        }
    }

    # the sending endpoint: its address, and its port for TCP and UDP or its message
    # type for ICMP, which Zeek uses as the ICMP connection's ports
    local src = p?$ip ? p$ip$src : p$ip6$src;
    if ( ! c?$flowmeter ) {
        c$flowmeter = new_state(src, now);
        if ( has_port )
            c$flowmeter$a_port = sport;
    }

    local s = c$flowmeter;
    local from_a = src == s$a_addr && ( ! has_port || ! s?$a_port || sport == s$a_port );
    local d = from_a ? s$a : s$b;

    ++d$pkts;

    # header size: the transport header (TCP header with options, 8 bytes for UDP and
    # ICMP); the payload is the rest of the IP payload
    local header_size = 0;
    if ( has_tcp )
        header_size = tcp_hl;
    else if ( proto == IPPROTO_UDP || proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6 )
        header_size = 8;
    if ( header_size > ip_payload )
        header_size = ip_payload;
    local data_size = ip_payload - header_size;

    d$header_tot += header_size;
    if ( d$pkts == 1 || header_size < d$header_min )
        d$header_min = header_size;
    if ( d$header_max < header_size )
        d$header_max = header_size;

    add_value(d$payload, data_size);
    add_value(s$payload, data_size);
    if ( data_size > 0 )
        ++d$data_pkts;

    if ( has_tcp ) {
        if ( tcp_flags & FIN > 0 )
            ++s$fin;
        if ( tcp_flags & SYN > 0 )
            ++s$syn;
        if ( tcp_flags & RST > 0 )
            ++s$rst;
        if ( tcp_flags & ACK > 0 )
            ++s$ack;
        if ( tcp_flags & ECE > 0 )
            ++s$ece;
        if ( tcp_flags & CWR > 0 )
            ++s$cwr;
        if ( tcp_flags & PSH > 0 )
            ++d$psh;
        if ( tcp_flags & URG > 0 )
            ++d$urg;
        if ( d$pkts == 1 )
            d$init_window = tcp_win;
        d$last_window = tcp_win;
    }

    # inter-arrival times: to the last packet in the same direction, and to the last
    # packet in either direction
    local have_iat = F;
    local iat_flow = 0 sec;
    if ( s$a?$last_time ) {
        iat_flow = now - s$a$last_time;
        have_iat = T;
    }
    if ( s$b?$last_time ) {
        local iat_b = now - s$b$last_time;
        if ( ! have_iat || iat_b < iat_flow )
            iat_flow = iat_b;
        have_iat = T;
    }
    local have_iat_dir = d?$last_time;
    local iat_dir = have_iat_dir ? now - d$last_time : 0 sec;

    if ( have_iat ) {
        local iat_flow_us = |iat_flow| * 1000000.0;

        # a gap longer than subflow_max_iat starts a new subflow
        if ( iat_flow > subflow_max_iat )
            ++s$subflows;

        # a gap longer than active_timeout is an idle period and ends the active
        # period, which counts if it lasted longer than 0; the next shorter gap
        # starts a new active period
        if ( iat_flow > active_timeout ) {
            add_value(s$idle, iat_flow_us);
            if ( s$in_active && s$active_now > 0.0 )
                add_value(s$active, s$active_now);
            s$in_active = F;
            s$new_active_phase = T;
        }
        else if ( s$new_active_phase ) {
            s$active_now = iat_flow_us;
            s$in_active = T;
            s$new_active_phase = F;
        }
        else
            s$active_now += iat_flow_us;

        add_value(s$iat, iat_flow_us);
    }

    if ( have_iat_dir )
        add_value(d$iat, |iat_dir| * 1000000.0);

    # bulk transmissions: consecutive data packets from one side, each less than
    # bulk_timeout after the previous one
    if ( data_size > 0 ) {
        local other = from_a ? s$b : s$a;
        if ( s?$last_data_a && s$last_data_a == from_a ) {
            # the previous data packet came from the same side
            local data_gap = now - d$last_data_time;
            if ( data_gap < bulk_timeout ) {
                ++d$run_pkts;
                d$run_bytes += data_size;
                d$run_time += |data_gap|;
            }
            else {
                end_bulk(d);
                start_bulk(d, data_size);
            }
        }
        else {
            # the first data packet, or the other side sent the previous one, which
            # ends its bulk
            if ( s?$last_data_a )
                end_bulk(other);
            start_bulk(d, data_size);
        }
        s$last_data_a = from_a;
        d$last_data_time = now;
    }

    d$last_time = now;
    s$last_time = now;
}

# if the connection is finished calculate all the features and write them to the log file
event connection_state_remove(c: connection) {
    if ( ! c?$flowmeter )
        return;

    local s = c$flowmeter;

    # forward is the originator's side, by the connection's final roles: endpoint a
    # is the originator if it has the originator's address and port (for ICMP, the
    # originator's message type, which Zeek uses as its port)
    local a_is_orig = s$a_addr == c$id$orig_h;
    if ( s?$a_port && ( is_tcp_port(c$id$orig_p) || is_udp_port(c$id$orig_p) || is_icmp_port(c$id$orig_p) ) )
        a_is_orig = a_is_orig && s$a_port == port_to_count(c$id$orig_p);
    local fwd = a_is_orig ? s$a : s$b;
    local bwd = a_is_orig ? s$b : s$a;

    # the last data packets may have been a bulk transmission
    end_bulk(fwd);
    end_bulk(bwd);

    # the last active period, if it lasted longer than 0
    if ( s$in_active && s$active_now > 0.0 )
        add_value(s$active, s$active_now);

    local payload_fwd = statistics(fwd$payload);
    local payload_bwd = statistics(bwd$payload);
    local payload_flow = statistics(s$payload);

    # the duration: from the first to the last packet, by the packets' times, which
    # never go backwards within a connection; rates are 0 for connections of duration 0
    local duration = s$last_time - s$first_time;
    local fwd_pkts_per_sec = 0.0;
    local bwd_pkts_per_sec = 0.0;
    local flow_pkts_per_sec = 0.0;
    local payload_bytes_per_second = 0.0;
    if ( duration > 0 usec ) {
        local seconds = |duration|;
        fwd_pkts_per_sec = fwd$pkts / seconds;
        bwd_pkts_per_sec = bwd$pkts / seconds;
        flow_pkts_per_sec = (fwd$pkts + bwd$pkts) / seconds;
        payload_bytes_per_second = payload_flow$tot / seconds;
    }

    local down_up_ratio = 0.0;
    if ( fwd$pkts > 0 )
        down_up_ratio = bwd$pkts / (1.0 * fwd$pkts);

    # bulk averages per bulk transmission, and bytes per second of bulk transmission
    local fwd_bulk_bytes = 0.0;
    local fwd_bulk_packets = 0.0;
    local fwd_bulk_rate = 0.0;
    local bwd_bulk_bytes = 0.0;
    local bwd_bulk_packets = 0.0;
    local bwd_bulk_rate = 0.0;
    if ( fwd$bulk_count > 0 ) {
        fwd_bulk_bytes = fwd$bulk_bytes / (1.0 * fwd$bulk_count);
        fwd_bulk_packets = fwd$bulk_pkts / (1.0 * fwd$bulk_count);
    }
    if ( bwd$bulk_count > 0 ) {
        bwd_bulk_bytes = bwd$bulk_bytes / (1.0 * bwd$bulk_count);
        bwd_bulk_packets = bwd$bulk_pkts / (1.0 * bwd$bulk_count);
    }
    if ( fwd$bulk_time > 0.0 )
        fwd_bulk_rate = fwd$bulk_bytes / fwd$bulk_time;
    if ( bwd$bulk_time > 0.0 )
        bwd_bulk_rate = bwd$bulk_bytes / bwd$bulk_time;

    local rec = FlowMeter::Features($uid=c$uid, $flow_duration=duration,
        $fwd_pkts_tot=fwd$pkts, $bwd_pkts_tot=bwd$pkts,
        $fwd_data_pkts_tot=fwd$data_pkts, $bwd_data_pkts_tot=bwd$data_pkts,
        $fwd_pkts_per_sec=fwd_pkts_per_sec, $bwd_pkts_per_sec=bwd_pkts_per_sec,
        $flow_pkts_per_sec=flow_pkts_per_sec, $down_up_ratio=down_up_ratio,
        $fwd_header_size_tot=fwd$header_tot, $fwd_header_size_min=fwd$header_min, $fwd_header_size_max=fwd$header_max,
        $bwd_header_size_tot=bwd$header_tot, $bwd_header_size_min=bwd$header_min, $bwd_header_size_max=bwd$header_max,
        $flow_FIN_flag_count=s$fin, $flow_SYN_flag_count=s$syn, $flow_RST_flag_count=s$rst,
        $fwd_PSH_flag_count=fwd$psh, $bwd_PSH_flag_count=bwd$psh, $flow_ACK_flag_count=s$ack,
        $fwd_URG_flag_count=fwd$urg, $bwd_URG_flag_count=bwd$urg,
        $flow_CWR_flag_count=s$cwr, $flow_ECE_flag_count=s$ece,
        $fwd_pkts_payload=payload_fwd, $bwd_pkts_payload=payload_bwd, $flow_pkts_payload=payload_flow,
        $fwd_iat=statistics(fwd$iat), $bwd_iat=statistics(bwd$iat), $flow_iat=statistics(s$iat),
        $payload_bytes_per_second=payload_bytes_per_second,
        $fwd_subflow_pkts=fwd$pkts / (1.0 * s$subflows), $bwd_subflow_pkts=bwd$pkts / (1.0 * s$subflows),
        $fwd_subflow_bytes=payload_fwd$tot / s$subflows, $bwd_subflow_bytes=payload_bwd$tot / s$subflows,
        $fwd_bulk_bytes=fwd_bulk_bytes, $bwd_bulk_bytes=bwd_bulk_bytes,
        $fwd_bulk_packets=fwd_bulk_packets, $bwd_bulk_packets=bwd_bulk_packets,
        $fwd_bulk_rate=fwd_bulk_rate, $bwd_bulk_rate=bwd_bulk_rate,
        $active=statistics(s$active), $idle=statistics(s$idle),
        $fwd_init_window_size=fwd$init_window, $bwd_init_window_size=bwd$init_window,
        $fwd_last_window_size=fwd$last_window, $bwd_last_window_size=bwd$last_window);

    # FlowMeter counts every packet Zeek assigns to the connection; conn.log's counts
    # (from Zeek's ConnSize analyzer) leave some out, such as the packets Zeek's
    # analysis rejected
    if ( c$orig?$num_pkts )
        rec$fwd_pkts_not_in_conn = fwd$pkts > c$orig$num_pkts ? fwd$pkts - c$orig$num_pkts : 0;
    if ( c$resp?$num_pkts )
        rec$bwd_pkts_not_in_conn = bwd$pkts > c$resp$num_pkts ? bwd$pkts - c$resp$num_pkts : 0;

    Log::write(FlowMeter::LOG, rec);
}
