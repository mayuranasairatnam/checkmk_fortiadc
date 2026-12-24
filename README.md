# API-based Checkmk Plugin for FortiADC

[<img src="docs/assets/octicons/download-16.svg" width="16" height="16" alt=""> Download MKP](https://github.com/mayuranasairatnam/checkmk_fortiadc/releases/latest) · [<img src="docs/assets/octicons/book-16.svg" width="16" height="16" alt=""> Installation](#installation)

[<img src="docs/assets/octicons/bug-16.svg" width="16" height="16" alt=""> Report a Bug](https://github.com/mayuranasairatnam/checkmk_fortiadc/issues/new?title=Bug%3A%20) · [<img src="docs/assets/octicons/light-bulb-16.svg" width="16" height="16" alt=""> Request a Feature](https://github.com/mayuranasairatnam/checkmk_fortiadc/issues/new?title=Feature%3A%20) · [<img src="docs/assets/octicons/git-pull-request-16.svg" width="16" height="16" alt=""> Contribute](CONTRIBUTING.md)

---

Author: **Mayuran Asairatnam** · Package: **check_fortiadc** · Version: **1.0.0**

Monitor FortiADC through the Checkmk special agent and the FortiADC REST API.
The agent runs on the Checkmk server and reads the root VDOM over HTTPS.

## Monitoring scope

| Service | Measurements and alert levels |
| --- | --- |
| FortiADC API | WARN if an optional API request fails |
| FortiADC System Hostname | Appliance hostname |
| FortiADC System Version | Firmware version and build |
| FortiADC System Serial Number | Appliance serial number |
| FortiADC System Platform Type | Hardware or virtual platform |
| FortiADC System HA Mode | High availability mode |
| FortiADC HA | Configuration synchronization status |
| FortiADC Uptime | Time since the last restart |
| FortiADC Resources | CPU, memory and disk utilization. Default WARN at 80%, CRIT at 90% |
| FortiADC Interface &lt;name&gt; | Link status, speed, bandwidth, packet rates and error rates |
| FortiADC Sessions | Active sessions and new connections per second |
| FortiADC Throughput | Inbound and outbound throughput |
| FortiADC Security | WAF, IPS, antivirus and DDoS event counts |
| FortiADC Virtual Server &lt;name&gt; | Administrative status, deployment mode, routing rules or pool, sessions, connection rate and throughput |
| FortiADC Backend &lt;virtual server&gt; / &lt;pool&gt; | Endpoint health, sessions, server RTT and application response time. WARN for a partial outage, CRIT if all monitored servers fail |
| FortiADC Backend &lt;pool&gt; | Health of enabled members when no enabled virtual server references the pool |
| FortiADC Certificate &lt;name&gt; | Remaining certificate lifetime. Default WARN below 30 days, CRIT below 14 days |
| FortiADC License VM | VM license status |
| FortiADC License FortiGuard &lt;name&gt; | Subscription validity and remaining lifetime. Default WARN below 30 days, CRIT below 14 days |
| FortiADC Signatures | Engine and database versions and time since the last update. Default WARN at 7 days, CRIT at 14 days |

Checkmk groups enabled pool members by virtual server and pool, including pools selected through content routing.

See the [monitoring reference](docs/monitoring.md) for metrics, graphs and alert behavior.

## Authentication methods

Use a dedicated REST API administrator with read access to the root VDOM.
Select its token from the Checkmk password store. See [authentication](docs/authentication.md).

## Installation

1. Download and enable the MKP under **Setup → Maintenance → Extension packages**.
2. Create a host with **Configured API integrations, no Checkmk agent**.
3. In **Setup**, search for **FortiADC** and restrict the rule to the host.
4. Select the stored API token and verify the TLS settings.
5. Activate changes, run service discovery and accept the services. Activate changes again.

See the [installation guide](docs/installation.md) for upgrade instructions.

## Compatibility and validation

- **Checkmk:** 2.4 and 2.5
- **Requirements:** Python 3 and HTTPS access to the FortiADC management address.
- **Compatibility:** The special agent uses the Python standard library and queries the root VDOM.
- **Validation:** Offline tests cover API collection, discovery, service states, metrics and packaging.

## Tested environments

| Component | Tested versions |
| --- | --- |
| FortiADC | 7.6.8 |
| Checkmk | 2.4, 2.5 |

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/installation.md) | Host and rule setup |
| [Authentication](docs/authentication.md) | API access and credentials |
| [Monitoring](docs/monitoring.md) | Services, thresholds and metrics |
| [Development](docs/development.md) | Tests, build and releases |

## Contributing and license

This project is independently developed and maintained. It is not affiliated with, sponsored by, or endorsed by the vendors of the products it integrates with.

See the [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under [GPL-2.0-or-later](LICENSE). Copyright (C) 2026 Mayuran Asairatnam.
The MKP includes the license text. Device and service subscriptions are separate.
This software is provided without warranty.

[GitHub Octicons](https://github.com/primer/octicons) are licensed under [MIT](docs/assets/octicons/LICENSE).
