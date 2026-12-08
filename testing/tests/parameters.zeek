# @TEST-DOC: The parameters can be redefined from a site script. With a 2 s bulk_timeout and a bulk_min_length of 3, 192.0.2.12's data packets 1.5 s apart form a bulk.
# @TEST-EXEC: zeek -D -C -r $TRACES/bulk.pcap $PACKAGE %INPUT > output
# @TEST-EXEC: fm-cut fwd_bulk_packets bwd_bulk_packets >> output
# @TEST-EXEC: btest-diff output

redef FlowMeter::subflow_max_iat = 2 sec;
redef FlowMeter::active_timeout = 10 sec;
redef FlowMeter::bulk_timeout = 2 sec;
redef FlowMeter::bulk_min_length = 3;

event zeek_init()
	{
	print FlowMeter::subflow_max_iat, FlowMeter::active_timeout, FlowMeter::bulk_timeout, FlowMeter::bulk_min_length;
	}
