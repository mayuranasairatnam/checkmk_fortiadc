# Installation and configuration

[← README](../README.md) · [Authentication](authentication.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Requirements

Use Checkmk 2.4 or 2.5 with HTTPS access to the FortiADC management address.
Prepare a [read-only REST API account](authentication.md#required-account-and-permissions)
and store its token in Checkmk.

## Install the package

Download the MKP from [GitHub Releases](https://github.com/mayuranasairatnam/checkmk_fortiadc/releases)
or [build it locally](development.md#source-layout-tests-and-reproducible-package-build).
For version 1.0.1, upload and enable `check_fortiadc-1.0.1.mkp` under
**Setup → Maintenance → Extension packages**.

## Configure the host and rule

1. Create a host for the FortiADC management address.
2. Select **Configured API integrations, no Checkmk agent**.
3. In **Setup**, search for **FortiADC** and create a special-agent rule.
4. Select the stored API token and restrict the rule to this host.
5. Save the rule and activate changes.

## Connection settings

The agent uses HTTPS on TCP port 443 with a 10-second timeout per request.
The management certificate must cover the address Checkmk uses for the host.

## Discover and check services

Run service discovery, review the [service list](monitoring.md#monitoring-scope-and-services)
and accept the services you want to monitor. Activate changes and check
**FortiADC API** for failed requests.

## Existing rules and services

After an upgrade, compare the discovered virtual servers and pools with the existing services. Review rules that match service names before removing vanished services.

## TLS certificate verification

The `tls` rule defaults to **Verify certificate** (`verify`). Make sure the
Checkmk site trusts the issuing CA. Select **Skip certificate verification**
(`skip`) only on a trusted test network.
