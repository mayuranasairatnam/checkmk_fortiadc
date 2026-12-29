# Authentication and API access

[← README](../README.md) · [Installation](installation.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Required account and permissions

Create a dedicated FortiADC REST API administrator for the root VDOM. Grant
read access to platform information, HA, FortiGuard, certificates, interfaces,
dashboard statistics, virtual servers, content routes and pool members.
Restrict access to the Checkmk server.

## Authentication methods

Save the API token in the Checkmk password store. Select it in the **FortiADC**
special-agent rule under **Networking**. The rule requires only the token.

## Connection and authentication

The agent retrieves the token at runtime and sends it in the `APITOKEN`
header over HTTPS on TCP port 443. It verifies the server certificate by
default and rejects redirects. See [TLS certificate verification](installation.md#tls-certificate-verification).

## API endpoints

The agent sends GET requests under `/api/` with `vdom=root`. The
[service table](monitoring.md#monitoring-scope-and-services) lists the paths.
For [backend statistics](monitoring.md#backend-statistics), allow access to
`slb/one_rs_status` as well as `load_balance_pool`.

## Error handling and credential protection

If `platform/info` fails, collection stops. **FortiADC API** lists failed
optional queries. The agent continues to report data from successful requests.

For a manual test, pass the token through standard input with `--token-stdin`.
Keep it out of command history. Remove hostnames, addresses, serial numbers
and backend identifiers before sharing diagnostic output.

## Troubleshooting

If collection fails, verify the management address, token, root VDOM permissions
and certificate chain. For a partial failure, check the endpoint named by
**FortiADC API**. If member health appears without statistics, check the
[virtual server and pool assignments](monitoring.md#backend-statistics).
