"""
FortiADC performance metrics, historical graphs and utilization bar.

Define graphs for resource usage, interface traffic and remaining lifetime.
"""
from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import Color, DecimalNotation, Metric, StrictPrecision, Unit
from cmk.graphing.v1.perfometers import Bidirectional, Closed, FocusRange, Open, Perfometer, Stacked

COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
# The monitor schema does not specify time or throughput units.
RAW = Unit(DecimalNotation(""), StrictPrecision(2))

PERCENT = Unit(DecimalNotation("%"), StrictPrecision(2))
metric_fortiadc_cpu_percent = Metric(
    name="fortiadc_cpu_percent", title=Title("CPU usage"), unit=PERCENT, color=Color.BLUE)
metric_fortiadc_memory_percent = Metric(
    name="fortiadc_memory_percent", title=Title("Memory usage"), unit=PERCENT, color=Color.PURPLE)
metric_fortiadc_disk_percent = Metric(
    name="fortiadc_disk_percent", title=Title("Disk usage"), unit=PERCENT, color=Color.GREEN)
metric_fortiadc_days = Metric(
    name="fortiadc_days", title=Title("Remaining lifetime"),
    unit=Unit(DecimalNotation("days"), StrictPrecision(1)), color=Color.ORANGE)
metric_fortiadc_sessioncount = Metric(
    name="fortiadc_sessioncount", title=Title("Active sessions"), unit=COUNT, color=Color.BLUE)
metric_fortiadc_conncntpersec = Metric(
    name="fortiadc_conncntpersec", title=Title("New connections per second"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(1)), color=Color.GREEN)
metric_fortiadc_throughput_in = Metric(
    name="fortiadc_throughput_in", title=Title("Inbound"), unit=RAW, color=Color.BLUE)
metric_fortiadc_throughput_out = Metric(
    name="fortiadc_throughput_out", title=Title("Outbound"), unit=RAW, color=Color.GREEN)
RESOURCE_RANGE = MinimalRange(0, 100)
graph_fortiadc_resources = Graph(
    name="fortiadc_resources", title=Title("FortiADC utilization"),
    simple_lines=["fortiadc_cpu_percent", "fortiadc_memory_percent", "fortiadc_disk_percent"],
    minimal_range=RESOURCE_RANGE)
graph_fortiadc_cpu = Graph(
    name="fortiadc_cpu", title=Title("FortiADC CPU usage"),
    simple_lines=["fortiadc_cpu_percent"], minimal_range=RESOURCE_RANGE)
graph_fortiadc_memory = Graph(
    name="fortiadc_memory", title=Title("FortiADC Memory usage"),
    simple_lines=["fortiadc_memory_percent"], minimal_range=RESOURCE_RANGE)
graph_fortiadc_disk = Graph(
    name="fortiadc_disk", title=Title("FortiADC Disk usage"),
    simple_lines=["fortiadc_disk_percent"], minimal_range=RESOURCE_RANGE)
perfometer_fortiadc_resources = Stacked(
    name="fortiadc_resources",
    upper=Perfometer(name="fortiadc_resources_cpu", focus_range=FocusRange(Closed(0), Closed(100)),
                     segments=["fortiadc_cpu_percent"]),
    lower=Perfometer(name="fortiadc_resources_memory", focus_range=FocusRange(Closed(0), Closed(100)),
                     segments=["fortiadc_memory_percent"]),
)
perfometer_fortiadc_cpu = Perfometer(
    name="fortiadc_cpu", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiadc_cpu_percent"])
graph_fortiadc_days = Graph(
    name="fortiadc_days", title=Title("FortiADC remaining lifetime"), simple_lines=["fortiadc_days"])
graph_fortiadc_sessions = Graph(
    name="fortiadc_sessions", title=Title("FortiADC active sessions"), simple_lines=["fortiadc_sessioncount"])
graph_fortiadc_connections = Graph(
    name="fortiadc_connections", title=Title("FortiADC new connections per second"),
    simple_lines=["fortiadc_conncntpersec"])
graph_fortiadc_throughput = Graph(
    name="fortiadc_throughput", title=Title("FortiADC throughput (API values)"),
    simple_lines=["fortiadc_throughput_in", "fortiadc_throughput_out"])
metric_fortiadc_waf = Metric(
    name="fortiadc_waf", title=Title("WAF"), unit=RAW, color=Color.BLUE)
metric_fortiadc_ips = Metric(
    name="fortiadc_ips", title=Title("IPS"), unit=RAW, color=Color.GREEN)
metric_fortiadc_av = Metric(
    name="fortiadc_av", title=Title("Antivirus"), unit=RAW, color=Color.PURPLE)
metric_fortiadc_ddos = Metric(
    name="fortiadc_ddos", title=Title("DDoS"), unit=RAW, color=Color.ORANGE)
graph_fortiadc_security = Graph(
    name="fortiadc_security", title=Title("Security events"),
    simple_lines=['fortiadc_waf', 'fortiadc_ips', 'fortiadc_av', 'fortiadc_ddos'])

BIT_RATE = Unit(DecimalNotation("bit/s"), StrictPrecision(2))
PACKET_RATE = Unit(DecimalNotation("/s"), StrictPrecision(2))
metric_fortiadc_if_in = Metric(
    name="fortiadc_if_in", title=Title("Inbound"), unit=BIT_RATE, color=Color.BLUE)
metric_fortiadc_if_out = Metric(
    name="fortiadc_if_out", title=Title("Outbound"), unit=BIT_RATE, color=Color.GREEN)
graph_fortiadc_traffic = Graph(
    name="fortiadc_traffic", title=Title("Interface traffic"),
    simple_lines=['fortiadc_if_in', 'fortiadc_if_out'])

metric_fortiadc_rx_packets = Metric(
    name="fortiadc_rx_packets", title=Title("Received packets"), unit=PACKET_RATE, color=Color.BLUE)
metric_fortiadc_tx_packets = Metric(
    name="fortiadc_tx_packets", title=Title("Sent packets"), unit=PACKET_RATE, color=Color.GREEN)
graph_fortiadc_packets = Graph(
    name="fortiadc_packets", title=Title("Interface packets"),
    simple_lines=['fortiadc_rx_packets', 'fortiadc_tx_packets'])

metric_fortiadc_rx_errors = Metric(
    name="fortiadc_rx_errors", title=Title("Receive errors"), unit=PACKET_RATE, color=Color.BLUE)
metric_fortiadc_tx_errors = Metric(
    name="fortiadc_tx_errors", title=Title("Transmit errors"), unit=PACKET_RATE, color=Color.GREEN)
graph_fortiadc_errors = Graph(
    name="fortiadc_errors", title=Title("Interface errors"),
    simple_lines=['fortiadc_rx_errors', 'fortiadc_tx_errors'])

metric_fortiadc_rx_drops = Metric(
    name="fortiadc_rx_drops", title=Title("Receive drops"), unit=PACKET_RATE, color=Color.BLUE)
metric_fortiadc_tx_drops = Metric(
    name="fortiadc_tx_drops", title=Title("Transmit drops"), unit=PACKET_RATE, color=Color.GREEN)
graph_fortiadc_drops = Graph(
    name="fortiadc_drops", title=Title("Interface drops"),
    simple_lines=['fortiadc_rx_drops', 'fortiadc_tx_drops'])

MILLISECONDS = Unit(DecimalNotation("ms"), StrictPrecision(2))
BYTES = Unit(DecimalNotation("B"), StrictPrecision(0))
metric_fortiadc_server_rtt = Metric(
    name="fortiadc_server_rtt", title=Title("Server RTT"), unit=MILLISECONDS, color=Color.BLUE)
metric_fortiadc_app_response_time = Metric(
    name="fortiadc_app_response_time", title=Title("Application response time"), unit=MILLISECONDS, color=Color.PURPLE)
metric_fortiadc_total_sessions = Metric(
    name="fortiadc_total_sessions", title=Title("Total sessions"), unit=COUNT, color=Color.GREEN)
metric_fortiadc_requests = Metric(
    name="fortiadc_requests", title=Title("Requests"), unit=COUNT, color=Color.BLUE)
metric_fortiadc_in_bytes = Metric(
    name="fortiadc_in_bytes", title=Title("Inbound bytes"), unit=BYTES, color=Color.BLUE)
metric_fortiadc_out_bytes = Metric(
    name="fortiadc_out_bytes", title=Title("Outbound bytes"), unit=BYTES, color=Color.GREEN)
graph_fortiadc_server_rtt = Graph(
    name="fortiadc_server_rtt", title=Title("Server RTT"), simple_lines=["fortiadc_server_rtt"])
graph_fortiadc_app_response_time = Graph(
    name="fortiadc_app_response_time", title=Title("Application response time"),
    simple_lines=["fortiadc_app_response_time"])
graph_fortiadc_backend_bytes = Graph(
    name="fortiadc_backend_bytes", title=Title("Backend byte totals"),
    simple_lines=["fortiadc_in_bytes", "fortiadc_out_bytes"])
graph_fortiadc_backend_totals = Graph(
    name="fortiadc_backend_totals", title=Title("Backend sessions and requests"),
    simple_lines=["fortiadc_total_sessions", "fortiadc_requests"])

perfometer_fortiadc_memory_percent = Perfometer(
    name="fortiadc_memory_percent", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiadc_memory_percent"],
)
perfometer_fortiadc_disk_percent = Perfometer(
    name="fortiadc_disk_percent", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiadc_disk_percent"],
)
perfometer_fortiadc_days = Perfometer(
    name="fortiadc_days", focus_range=FocusRange(Open(0), Open(365)), segments=["fortiadc_days"],
)
perfometer_fortiadc_sessioncount = Perfometer(
    name="fortiadc_sessioncount", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_sessioncount"],
)
perfometer_fortiadc_conncntpersec = Perfometer(
    name="fortiadc_conncntpersec", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_conncntpersec"],
)
perfometer_fortiadc_throughput_in_pair = Bidirectional(
    name="fortiadc_throughput_in_pair",
    left=Perfometer(name="fortiadc_throughput_in_pair_left", focus_range=FocusRange(Closed(0), Open(1000000)),
                    segments=["fortiadc_throughput_in"]),
    right=Perfometer(name="fortiadc_throughput_in_pair_right", focus_range=FocusRange(Closed(0), Open(1000000)),
                     segments=["fortiadc_throughput_out"]),
)
perfometer_fortiadc_if_in_pair = Bidirectional(
    name="fortiadc_if_in_pair",
    left=Perfometer(name="fortiadc_if_in_pair_left", focus_range=FocusRange(Closed(0), Open(1000000)),
                    segments=["fortiadc_if_in"]),
    right=Perfometer(name="fortiadc_if_in_pair_right", focus_range=FocusRange(Closed(0), Open(1000000)),
                     segments=["fortiadc_if_out"]),
)
perfometer_fortiadc_waf = Perfometer(
    name="fortiadc_waf", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_waf"],
)
perfometer_fortiadc_ips = Perfometer(
    name="fortiadc_ips", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_ips"],
)
perfometer_fortiadc_av = Perfometer(
    name="fortiadc_av", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_av"],
)
perfometer_fortiadc_ddos = Perfometer(
    name="fortiadc_ddos", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_ddos"],
)
perfometer_fortiadc_server_rtt = Perfometer(
    name="fortiadc_server_rtt", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_server_rtt"],
)
perfometer_fortiadc_app_response_time = Perfometer(
    name="fortiadc_app_response_time", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_app_response_time"],
)
perfometer_fortiadc_total_sessions = Perfometer(
    name="fortiadc_total_sessions", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_total_sessions"],
)
perfometer_fortiadc_requests = Perfometer(
    name="fortiadc_requests", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiadc_requests"],
)
perfometer_fortiadc_in_bytes_pair = Bidirectional(
    name="fortiadc_in_bytes_pair",
    left=Perfometer(name="fortiadc_in_bytes_pair_left", focus_range=FocusRange(Closed(0), Open(1000000)),
                    segments=["fortiadc_in_bytes"]),
    right=Perfometer(name="fortiadc_in_bytes_pair_right", focus_range=FocusRange(Closed(0), Open(1000000)),
                     segments=["fortiadc_out_bytes"]),
)
