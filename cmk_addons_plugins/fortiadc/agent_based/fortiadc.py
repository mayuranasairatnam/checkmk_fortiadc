"""
Discover FortiADC monitoring services from a filtered API snapshot.

Associate virtual servers with content routes and pools. Evaluate
backend health, resource usage, certificates and licensing.
"""
from datetime import datetime, timezone
import json
import math
import re

from cmk.agent_based.v2 import AgentSection, CheckPlugin, HostLabel, Metric, Result, Service, State, check_levels, render

SIGNATURE_AGE = ("fixed", (7.0, 14.0))
SYSTEM_FIELDS = {
    "FortiADC System Version": "version",
}
RESOURCES = (
    ("CPU usage", "cpu_usage", "fortiadc_cpu_percent"),
    ("Disk usage", "disk_usage", "fortiadc_disk_percent"),
    ("Memory usage", "mem_usage", "fortiadc_memory_percent"),
)
SIGNATURE_NAMES = {
    "AVDB": "Antivirus", "AVEN": "Antivirus", "EXDB": "Antivirus",
    "DLDB": "DLP", "FURL": "URL Filtering", "HCDB": "Credential Stuffing Defense",
    "IPGE": "GeoIP", "IRDB": "IP Reputation", "NIDB": "IPS", "NIEN": "IPS",
}
SERIES = {
    "Concurrent Connections": ("sessioncount", "Sessions"),
    "Connections per Second": ("conncntpersec", "Connections/s"),
    "Inbound Throughput": ("throughput_in", "Inbound"),
    "Outbound Throughput": ("throughput_out", "Outbound"),
    "waf": ("waf", "WAF"), "ips": ("ips", "IPS"), "av": ("av", "Antivirus"), "ddos": ("ddos", "DDoS"),
    "if_in": ("if_in", "Inbound"), "if_out": ("if_out", "Outbound"),
    "if_rx_pkts": ("rx_packets", "RX packets"), "if_tx_pkts": ("tx_packets", "TX packets"),
    "if_rx_errs": ("rx_errors", "RX errors"), "if_tx_errs": ("tx_errors", "TX errors"),
    "if_rx_drps": ("rx_drops", "RX drops"), "if_tx_drps": ("tx_drops", "TX drops"),
}


def parse_fortiadc(string_table):
    """
    Index appliance services and group backend measurements by virtual server and pool.

    Input:
        string_table: Single JSON line from the special agent.

    Output:
        Mapping of services to monitoring fields with HA status included in System Summary.

    """
    data = json.loads(string_table[0][0])
    system = data["system"]
    firmware = str(system.get("firmwareVersion") or "").strip()
    version = re.search(r"(?<!\S)[vV]?(\d+\.\d+(?:\.\d+)?)\b", firmware)
    if version:
        system["version"] = version[1]
        system["platform"] = firmware[:version.start()].strip()
    items = {"FortiADC API": ("API", data["errors"]), "FortiADC Uptime": ("Uptime", system)}
    items["FortiADC System Summary"] = ("Overview", system)
    for item in SYSTEM_FIELDS:
        items[item] = ("System", system)
    if "ha" in data:
        system["haStatus"] = data["ha"]["mode"].replace("-", " ").title()
        system["ha"] = data["ha"]
    for key, label in (("resources", "Resources"), ("license", "License VM"), ("sessions", "Sessions"),
                       ("security", "Security"), ("throughput", "Throughput")):
        if key in data:
            items["FortiADC " + label] = (label, data[key])
    for key, label in (("system_interface", "Interface"), ("system_certificate_local", "Certificate"),
                       ("load_balance_virtual_server", "Virtual Server")):
        for row in data.get(key, []):
            if (label == "Certificate" and all(
                    row.get(flag) in (1, "1") for flag in ("_nondeletable", "_noneditable"))):
                continue
            items[f"FortiADC {label} {row['mkey']}"] = (label, row)
    routes = {r["mkey"]: r.get("pool") for r in data.get("load_balance_content_routing", [])}
    owners = {}
    for server in data.get("load_balance_virtual_server", []):
        pools = [server.get("pool")]
        if server.get("content-routing") == "enable":
            names = server.get("content-routing-list", "").split()
            server["routes"] = [f"{name} → {routes.get(name) or '?'}" for name in names]
            pools.extend(routes.get(name) for name in names)
        for name in pools:
            if name and server.get("status") == "enable":
                owners.setdefault(name, set()).add(server["mkey"])
    for pool in data.get("load_balance_pool", []):
        members = [member for member in pool["members"] if member.get("status") != "disable"]
        if not members:
            continue
        for member in members:
            if member.get("health_check_inherit") == "enable":
                member["monitor"] = pool.get("health_check")
                member["probe"] = pool.get("health_check_list")
            else:
                member["monitor"] = member.get("m_health_check")
                member["probe"] = member.get("m_health_check_list")
        for owner in sorted(owners.get(pool["mkey"], {""})):
            prefix = f"{owner} / " if owner else ""
            items[f"FortiADC Backend {prefix}{pool['mkey']}"] = ("Backend", (owner, members))
    if data.get("signatures"):
        entries = []
        labels = {"AVEN": "Engine version", "NIEN": "Engine version",
                  "AVDB": "Regular database", "EXDB": "Extended database"}
        for key, row in data["signatures"].items():
            name = SIGNATURE_NAMES.get(key, key)
            title = labels.get(key, "Signature version")
            component = f"{name} {title.removesuffix(' version')}" if key in labels else name
            entries.append((component, f"{title}: {row['version']}", row.get("update_time")))
        items["FortiADC Signatures"] = ("Signatures", entries)
    for key, row in data.get("subscriptions", {}).items():
        items["FortiADC License FortiGuard " + key] = ("FortiGuard", row)
    return items


def host_labels_fortiadc(section):
    """
    Derive Fortinet host labels from the FortiADC System Summary record.

    Input:
        section: Indexed FortiADC snapshot.

    Output:
        Yields vendor, product and available model, deployment, version and HA labels.

    """
    yield HostLabel("cmk/vendor", "fortinet")
    yield HostLabel("fortinet/product", "fortiadc")
    system = section["FortiADC System Summary"][1]
    platform = system.get("platform", "").upper()
    model = re.fullmatch(r"(?:FORTIADC|FAD)[ -]?(VM(?:\d+)?|\d+[A-Z0-9-]*)", platform)
    if model:
        virtual = model[1].startswith("VM")
        yield HostLabel("fortinet/model", "FAD-VM" if virtual else "FAD-" + model[1])
        yield HostLabel("fortinet/deployment", "virtual" if virtual else "hardware")
    if system.get("version"):
        yield HostLabel("fortinet/version", system["version"])
    mode = "-".join(str(system.get("haStatus")).lower().split())
    modes = {"standalone": "standalone", "stand-alone": "standalone",
             "a-p": "active-passive", "active-passive": "active-passive",
             "a-a": "active-active", "active-active": "active-active"}
    if mode in modes:
        yield HostLabel("fortinet/ha_mode", modes[mode])


def discover_fortiadc(section):
    """
    Discover grouped backends, active interfaces, enabled virtual servers and system services.

    Input:
        section: Indexed FortiADC snapshot.

    Output:
        Yields services for system data and relevant objects.

    """
    for item, (kind, row) in section.items():
        if kind == "Interface" and row.get("availability") != "UP":
            continue
        if kind in ("Interface", "Virtual Server") and row.get("status") in ("down", "disable"):
            continue
        yield Service(item=item)


def status(label, value, good, bad):
    """
    Map known appliance states to Checkmk states.

    Input:
        label: Field description.
        value: Reported state.
        good: Healthy lowercase values.
        bad: Failed lowercase values.

    Output:
        Result with UNKNOWN for unrecognized values.

    """
    token = str(value).strip().lower()
    state = State.OK if token in good else State.CRIT if token in bad else State.UNKNOWN
    return Result(state=state, summary=f"{label}: {value}")


def render_resource_percent(value):
    """
    Format resource utilization with two decimal places.

    Input:
        value: Utilization in percent.

    Output:
        Percentage string for the service summary.

    """
    return f"{value:.2f}%"


def check_signatures(entries, levels, today):
    """
    Evaluate signature and engine ages together using UTC calendar dates.

    Input:
        entries: Component names, version descriptions and update timestamps.
        levels: Fixed upper warning and critical ages in days or disabled age levels.
        today: Current UTC date used to calculate elapsed calendar days.

    Output:
        One result with the worst state, affected component names and all versions and dates.

    """
    warnings = []
    critical = []
    details = []
    for name, version, timestamp in sorted(entries):
        date = str(timestamp or "Unavailable")
        if date[:10] in ("1969-12-31", "1970-01-01"):
            date = "Never"
        try:
            updated = datetime.fromisoformat(date)
        except ValueError:
            reason = date if date in ("Never", "Unavailable") else "Invalid date"
            warnings.append(name)
            status = f"WARN ({reason})"
        else:
            if updated.tzinfo:
                updated = updated.astimezone(timezone.utc)
            age = (today - updated.date()).days
            if age < 0:
                warnings.append(name)
                status = "WARN (future date)"
            elif levels[0] == "fixed" and age >= levels[1][1]:
                critical.append(name)
                status = f"CRIT ({age} days)"
            elif levels[0] == "fixed" and age >= levels[1][0]:
                warnings.append(name)
                status = f"WARN ({age} days)"
            else:
                status = f"OK ({age} days)"
        details.append(f"{name} — {version}, Last update: {date}, {status}")
    summary = [f"Components: {len(entries)}"]
    for label, names in (("CRIT", critical), ("WARN", warnings)):
        if names:
            suffix = f" (+{len(names) - 3})" if len(names) > 3 else ""
            summary.append(f"{label}: {', '.join(names[:3])}{suffix}")
    state = State.CRIT if critical else State.WARN if warnings else State.OK
    return Result(state=state, summary=", ".join(summary), details="\n".join(details))


BACKEND_FIELDS = {
    "current_sessions": ("sessioncount", "Sessions", ""),
    "server_rtt": ("server_rtt", "Server RTT", " ms"),
    "app_response": ("app_response_time", "Application response time", " ms"),
    "total_sessions": ("total_sessions", "Total sessions", ""),
    "requests": ("requests", "Requests", ""),
    "in_bytes": ("in_bytes", "Inbound", " B"),
    "out_bytes": ("out_bytes", "Outbound", " B"),
}


def check_backend(owner, members):
    """
    Report endpoint health and aggregate complete backend measurements for one service.

    Input:
        owner: Virtual server name or an empty string for an unassigned pool.
        members: Enabled pool members with per-route counts, byte totals and timing in milliseconds.

    Output:
        Yields health results, summed counters, peak timing metrics and a compact summary.
        Down members yield WARN if another monitored member is up, otherwise CRIT.

    """
    has_up_member = any(
        member["monitor"] == "enable" and str(member.get("hc_status")) == "1"
        for member in members
    )
    down_state = State.WARN if has_up_member else State.CRIT
    readings = []
    for member in members:
        host = member.get("real_server_id") or member.get("address") or member["mkey"]
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        endpoint = f"{host}:{member.get('port', '?')}"
        monitor = member["monitor"]
        if monitor != "enable":
            state = State.WARN
            label = "Disabled" if monitor == "disable" else "Unavailable"
            summary = f"{endpoint} (Health check: {label})"
        else:
            state, label = {"1": (State.OK, "Up"), "0": (down_state, "Down")}.get(
                str(member.get("hc_status")), (State.UNKNOWN, "Unknown"))
            probe = member.get("probe") or "Enabled"
            if label == "Down" and member.get("probe"):
                probe += " failed"
            summary = f"{endpoint} ({label}, Health check: {probe})"
        details = [summary]
        routes = member.get("statistics", {}).get(owner, {})
        if not routes:
            readings.append({})
        for route, values in routes.items():
            readings.append(values)
            fields = [f"{title}: {values[key]}{unit}" for key, (_, title, unit) in BACKEND_FIELDS.items()
                      if key in values]
            details.append((route or "Direct") + " — " + (", ".join(fields) or "Statistics unavailable"))
        yield Result(state=state, summary=summary, details="\n".join(details))
    for key, (metric, title, unit) in BACKEND_FIELDS.items():
        if not readings or not all(key in values for values in readings):
            continue
        timing = key in ("server_rtt", "app_response")
        value = (max if timing else sum)(values[key] for values in readings)
        yield Metric("fortiadc_" + metric, value)
        if key == "current_sessions" or timing:
            prefix = "Max " if timing and len(readings) > 1 else ""
            yield Result(state=State.OK, summary=f"{prefix}{title}: {value}{unit}")


def check_fortiadc(item, params, section):
    """
    Evaluate FortiADC services including licenses, grouped member health, sessions and timing.

    Input:
        item: Service item selected during discovery.
        params: Upper utilization limits in percent, maximum signature age and minimum lifetime in days.
        section: Indexed FortiADC snapshot.

    Output:
        Yields a labeled System Summary with HA sync severity and local and HA serial numbers or other service results and metrics.
        Virtual servers report administrative status without evaluating aggregate availability.

    """
    if item not in section:
        yield Result(state=State.UNKNOWN, summary="Object missing from API snapshot")
        return
    kind, row = section[item]
    if kind == "API":
        yield Result(state=State.WARN if row else State.OK,
                     summary="Failed queries: " + ", ".join(row) if row else "All queries succeeded")
    elif kind == "Overview":
        values = []
        for field in ("hostName", "platform", "serialNumber", "haStatus"):
            value = row.get(field)
            values.append(value.strip() if isinstance(value, str) and value.strip() else "unavailable")
        hostname, platform, serial, mode = values
        if all(value == "unavailable" for value in values):
            yield Result(state=State.UNKNOWN, summary="System information unavailable")
            return
        details = f"Hostname: {hostname}\nPlatform Model: {platform}\nSerial Number: {serial}\nHA Mode: {mode}"
        normalized = mode.lower().replace("-", "").replace(" ", "")
        summary = f"Hostname: {hostname}, Platform Model: {platform}, SN: {serial}, HA: {mode}"
        if normalized == "standalone":
            state = State.OK
            details += "\nConfiguration sync: Standalone"
        elif "ha" not in row:
            state = State.UNKNOWN
            details += "\nConfiguration sync: unavailable"
        else:
            ha = row["ha"]
            sync = ha.get("cfg_sync_state") or "unavailable"
            state = status("Configuration sync", sync, {"synchronized", "in sync", "in-sync", "synced"},
                           {"out of sync", "out-of-sync", "not synchronized", "failed"}).state
            summary += f", Configuration sync: {sync}"
            details += f"\nConfiguration sync: {sync}\nLocal state: {ha.get('local_state', 'unknown')}"
            peers = ", ".join(row.get("ha_peer_serials", [])) or "unavailable"
            if row.get("ha_peer_serials"):
                summary += f", HA SN: {peers}"
            details += f"\nHA peer serial numbers: {peers}"
        yield Result(state=state, summary=summary, details=details)
    elif kind == "System":
        value = str(row.get(SYSTEM_FIELDS[item]) or "").strip()
        if not value:
            yield Result(state=State.UNKNOWN, summary=f"Missing field: {item}")
        elif item == "FortiADC System Version":
            yield Result(state=State.OK, summary=value, details=row["firmwareVersion"])
        else:
            yield Result(state=State.OK, summary=value)
    elif kind == "Uptime":
        match = re.fullmatch(r"(\d+)d,\s*(\d+)h,\s*(\d+)m,\s*(\d+)s", str(row.get("systemUpTime", "")))
        if not match:
            yield Result(state=State.UNKNOWN, summary="Invalid uptime")
        else:
            seconds = sum(int(n) * factor for n, factor in zip(match.groups(), (86400, 3600, 60, 1)))
            yield Result(state=State.OK, summary=render.timespan(seconds))
            yield Metric("uptime", seconds)
    elif kind == "Resources":
        for label, field, metric in RESOURCES:
            value = row.get(field)
            if type(value) not in (int, float) or not 0 <= value <= 100:
                yield Result(state=State.UNKNOWN, summary=f"{label}: invalid or missing")
                continue
            yield from check_levels(value, levels_upper=params["levels"], metric_name=metric,
                                    label=label, render_func=render_resource_percent, boundaries=(0, 100))
    elif kind == "License VM":
        text = row.lower()
        if "expired" in text or "invalid" in text:
            state = State.CRIT
        elif text.startswith(("valid", "trial")):
            state = State.OK
        else:
            state = State.UNKNOWN
        label = "Trial" if text.startswith("trial") and state == State.OK else row
        yield Result(state=state, summary=f"License: {label}", details=row)
        match = re.search(r"expire in (\d+) days? (\d+) hours? (\d+) mins?", text)
        if match:
            days, hours, minutes = map(int, match.groups())
            yield from check_levels(days + hours / 24 + minutes / 1440, levels_lower=params["days"],
                                    metric_name="fortiadc_days", label="Remaining", render_func=render_days)
    elif kind == "Signatures":
        yield check_signatures(row, params.get("signature_age", SIGNATURE_AGE), datetime.now(timezone.utc).date())
    elif kind in ("Certificate", "FortiGuard"):
        if kind == "Certificate":
            yield status("Certificate", row.get("status"), {"ok", "valid"}, {"expired", "invalid", "revoked"})
        date = row.get("validto") or row.get("expire", "")
        try:
            expiry = expiration(date)
        except ValueError:
            yield Result(state=State.UNKNOWN, summary=f"Unsupported expiry: {date}")
        else:
            days = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
            if days <= 0 or kind == "FortiGuard":
                yield Result(state=State.CRIT if days <= 0 else State.OK, summary=f"Expiry: {date}")
            yield from check_levels(days, levels_lower=params["days"], metric_name="fortiadc_days",
                                    label="Remaining", render_func=render_days)
    elif kind == "Interface":
        yield status("Admin", row.get("status"), {"up"}, {"down"})
        yield status("Link", str(row.get("availability")).lower(), {"up"}, {"down"})
        for key, label in (("type", "Type"), ("ip", "Address"), ("speed", "Speed")):
            if row.get(key):
                value = row[key].capitalize() if key == "type" else row[key]
                yield Result(state=State.OK, summary=f"{label}: {value}")
        yield from samples(row.get("traffic", {}))
    elif kind == "Backend":
        yield from check_backend(*row)
    elif kind == "Virtual Server":
        admin = {"enable": "Enabled", "disable": "Disabled"}.get(row.get("status"), row.get("status"))
        yield status("Status", admin, {"enabled"}, {"disabled", "maintenance"})
        mode = "Content Routing" if "routes" in row else "Server Pool" if row.get("pool") else None
        if mode:
            yield Result(state=State.OK, summary=f"Deployment Mode: {mode}")
        yield Result(state=State.OK, summary=f"Virtual Server: {row['mkey']}")
        address = row.get("address6") if row.get("addr-type") == "ipv6" else row.get("address")
        yield Result(state=State.OK, notice=f"Virtual IP: {address}, Port: {row.get('port', '?')}")
        for key, label in (("type", "Type"), ("profile", "Profile"), ("waf-profile", "WAF profile")):
            if row.get(key):
                yield Result(state=State.OK, notice=f"{label}: {row[key]}")
        if "routes" in row:
            names = row.get("content-routing-list", "").split()
            yield Result(state=State.OK, summary="Content Routing: " + (", ".join(names) or "none"),
                         details="Content Routing: " + (", ".join(row["routes"]) or "none"))
        if row.get("pool"):
            yield Result(state=State.OK, summary="Server Pool: " + row["pool"])
        yield from samples(row.get("sessions", {}))
        yield from samples(row.get("throughput", {}), details_only=True)
    elif kind in ("Sessions", "Throughput", "Security"):
        yield from samples(row)


def samples(values, *, details_only=False):
    """
    Report measurements and keep interface packet, error and drop rates in the details.

    Input:
        values: Latest samples by series, with interface traffic in bits/s and packet counters in packets/s.
        details_only: Show valid measurements only in the service details when true.

    Output:
        Yields metrics and summaries or detail notices. Invalid samples report UNKNOWN.

    """
    for key, value in values.items():
        name, title = SERIES[key]
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            yield Result(state=State.UNKNOWN, summary=f"{title}: invalid sample")
            continue
        yield Metric("fortiadc_" + name, value)
        if key in ("if_in", "if_out"):
            title = "In" if key == "if_in" else "Out"
            formatted = render.networkbandwidth(value / 8)
        elif key.startswith("if_"):
            yield Result(state=State.OK, notice=f"{title}: {value:.2f}/s")
            continue
        else:
            formatted = f"{value:g}"
        if details_only:
            yield Result(state=State.OK, notice=f"{title}: {formatted}")
        else:
            yield Result(state=State.OK, summary=f"{title}: {formatted}")


def expiration(date):
    """
    Parse ISO expiration dates and FortiADC timestamps with explicit zone abbreviations.

    Input:
        date: Certificate or subscription expiry string. Dates without a zone use UTC.

    Output:
        Timezone-aware expiry instant. Raises ValueError for unsupported timestamps.

    """
    offsets = {"PST": "-08:00", "PDT": "-07:00", "CET": "+01:00", "CEST": "+02:00",
               "GMT": "+00:00", "UTC": "+00:00"}
    timestamp, _, zone = date.rpartition(" ")
    if zone in offsets:
        date = timestamp + offsets[zone]
    parsed = datetime.fromisoformat(date)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def render_days(value):
    """
    Format remaining lifetime.

    Input:
        value: Remaining lifetime in days.

    Output:
        Text with one decimal place and a day unit.

    """
    return f"{value:.1f} days"


agent_section_fortiadc = AgentSection(name="fortiadc", parse_function=parse_fortiadc,
                                     host_label_function=host_labels_fortiadc)
check_plugin_fortiadc = CheckPlugin(
    name="fortiadc", service_name="%s", discovery_function=discover_fortiadc,
    check_function=check_fortiadc, check_ruleset_name="fortiadc",
    check_default_parameters={"signature_age": SIGNATURE_AGE, "levels": ("fixed", (80.0, 90.0)), "days": ("fixed", (30.0, 14.0))},
)
