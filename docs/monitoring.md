# Services, metrics and thresholds

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Development](development.md)

## Deployment and feature support

One host represents one FortiADC management address. The agent reads the
root VDOM over HTTPS. The standalone FortiADC-VM 7.6.8 test covered direct
API collection and backend statistics for four pools.

## Host labels

Discovery sets `cmk/vendor=fortinet` and `fortinet/product=fortiadc`. Recognized
firmware and HA fields also provide `fortinet/model`, `fortinet/deployment`,
`fortinet/version` and `fortinet/ha_mode`.

## Monitoring scope and services

Paths in the table are relative to `/api/`. Service names start with
**FortiADC**. The latest dashboard sample supplies each measurement.
Zero is a valid value.

| Service | API source | What the check reports |
| --- | --- | --- |
| API | All requests | WARN for failed optional requests |
| System Summary | platform/info and system_ha/brief_status | Hostname, platform model, HA mode and configuration sync with serials in the summary and details |
| System Version, Uptime | platform/info | Full build in version details and uptime in seconds |
| Resources | fast_statis/get_devhw_history | CPU, memory and disk usage in percent |
| Sessions, Throughput | fast_statis/sessions_all, fast_statis/throughput_all | Concurrent connections, connections per second, inbound and outbound throughput for the appliance |
| Security | dashboard/get_security_vdom_history | Sums of event categories for WAF, IPS, antivirus and DDoS in the latest sample |
| Interface | system_interface, fast_statis/get_if_history | Admin and link state, IP, speed setting and bandwidth in the summary. RX and TX packet, error and drop rates in service details and graphs |
| Virtual Server | load_balance_virtual_server, load_balance_content_routing | Administrative status, deployment mode, virtual server name, routes or pool, sessions and connections per second |
| Backend | load_balance_pool, slb/one_rs_status | One service per virtual server and pool. Each endpoint shows its health and monitoring state. Missing health checks produce WARN |
| Certificate | system_certificate_local | Status and remaining days for local certificates except protected defaults |
| Signatures | platform/license_info | Database or engine versions with update timestamps, independent of license expiry |
| License VM, License FortiGuard | platform/license_info | VM status, trial lifetime when reported and subscriptions with known expiry dates |

Virtual server services ignore aggregate availability. Check the **FortiADC Backend**
services for server health. The virtual server details show the VIP, port, type,
profiles, route-to-pool assignments and throughput.

Discovery skips inactive interfaces and disabled virtual servers and members.
Certificates marked both noneditable and nondeletable are excluded. If either
flag is absent, the certificate remains visible. Pools without an identified
active virtual server use the pool name alone. The signature service lists engine
and database versions separately with their update dates.
Each active interface adds one history request. Each enabled virtual server adds
two requests for sessions and throughput. The tested endpoints did not
provide operation mode or log database health.

### Backend statistics

The agent makes one additional `slb/one_rs_status` request for each enabled
member per virtual server, route and pool. Direct pools use an empty route.
Unassigned pools retain health monitoring without session statistics.

The summary shows the configured health check and active sessions. Server
RTT and application response time appear in milliseconds. Details include each
route's total sessions, requests and inbound and outbound byte counts.
Graphs use the sum of counts and the highest timing value across members
and routes. Incomplete measurements are omitted from aggregates. A failed
request appears in **FortiADC API** and leaves health monitoring available.

### FortiADC Signatures

Run discovery after upgrading. Accept **FortiADC Signatures**, review its details
and remove the vanished per-signature services. The summary shows the number
of components and up to three affected names per severity. Details list every
reported version, last update and state. Licenses remain separate.

The service measures age in UTC calendar days. It cannot verify whether a
newer release exists upstream. Configure **Signature age** in the existing
**FortiADC utilization and expiration** rule. The defaults are WARN at 7 days
and CRIT at 14 days. One critical component makes the whole service critical.
Missing, invalid, future or placeholder update dates produce WARN even when
age thresholds are disabled. An unlicensed device may therefore report WARN.

## Rules and defaults

Use **FortiADC utilization and expiration** under **Networking** to adjust thresholds
by item. Utilization defaults to WARN at 80% and CRIT at 90%. Remaining lifetime
defaults to WARN below 30 days and CRIT below 14 days. Expired certificates and
subscriptions are CRIT. Unrecognized health
states and unsupported expiry formats report UNKNOWN. Timestamps without a zone
use UTC. Explicit ISO offsets, UTC, GMT, PST, PDT, CET and CEST are supported.

## Metric units

Interface traffic uses bits per second. Packet, error and drop rates use
packets per second. The agent preserves the dashboard values for appliance
and virtual server throughput. Backend traffic totals are measured in bytes.
Uptime uses seconds and remaining lifetime uses days.

## Graphs

| Services | Graphs |
| --- | --- |
| FortiADC Resources | Combined and individual CPU, disk and memory usage in percent |
| FortiADC Interface &lt;port&gt; | Inbound and outbound traffic, packets, errors and drops |
| FortiADC Sessions, FortiADC Virtual Server | Active sessions and new connections per second |
| FortiADC Throughput, FortiADC Virtual Server | Inbound and outbound throughput |
| FortiADC Backend | Active sessions, server RTT, application response time, byte totals, total sessions and requests |
| FortiADC Security | WAF, IPS, antivirus and DDoS events |
| FortiADC Certificate, FortiADC License VM, FortiADC License FortiGuard | Remaining lifetime when available |
| FortiADC Uptime | Checkmk's built-in uptime graph |

## Perf-O-Meters

Service views include Perf-O-Meters for CPU, memory, disk, certificate and license lifetime, sessions, throughput, security events, interface traffic and backend timing.
Checkmk selects a matching display from the metrics reported by each service.
The focus range controls the scale and does not change alert thresholds.
Traffic displays show incoming traffic on the left and outgoing traffic on the right.
The stacked resource display places CPU above memory. Individual resource metrics also have single bars.

## Troubleshooting

If discovery returns no services, check [API access](authentication.md#troubleshooting).
For missing backend metrics, verify the virtual server assignment and check
**FortiADC API** for failed statistics requests. A disabled pool member is
excluded from discovery. A failed health check produces WARN if at least one other
monitored member in the pool is up. If no monitored member is up, a failed
health check produces CRIT. An unavailable or disabled health check produces WARN.
