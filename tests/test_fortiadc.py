"""
Exercise FortiADC collection and service evaluation without a Checkmk site.

Use simulated API responses to verify service discovery, states and metrics.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1] / "cmk_addons_plugins/fortiadc"
agent = runpy.run_path(str(ROOT / "libexec/agent_fortiadc"))


def make_result(*, state, summary=None, notice=None, details=None):
    """
    Enforce the Checkmk Result message contract in offline tests.

    Input:
        state: Checkmk state.
        summary: Text always shown in the service summary.
        notice: Text shown only in details when the result is OK.
        details: Optional extended service text.

    Output:
        Simulated result with visible summary and details, or ValueError for invalid messages.

    """
    if (summary is None) == (notice is None):
        raise ValueError("Specify exactly one of summary and notice")
    return SimpleNamespace(state=state, summary=summary or (notice if state else ""),
                           details=details or summary or notice)


api = SimpleNamespace(
    AgentSection=SimpleNamespace, CheckPlugin=SimpleNamespace, Service=SimpleNamespace, HostLabel=Mock(side_effect=lambda k, v: (k, v)),
    State=SimpleNamespace(OK=0, WARN=1, CRIT=2, UNKNOWN=3), Result=make_result,
    Metric=Mock(), check_levels=Mock(return_value=[]), render=Mock(),
)
with patch.dict(sys.modules, {"cmk.agent_based.v2": api}):
    module = runpy.run_path(str(ROOT / "agent_based/fortiadc.py"))
    plugin = module["check_plugin_fortiadc"]
    parse = module["agent_section_fortiadc"].parse_function
    labels = module["agent_section_fortiadc"].host_label_function


class MonitoringTests(unittest.TestCase):
    def setUp(self):
        """
        Create sanitized FortiADC fixtures with routing, member health and backend statistics.

        Input:
            None.

        Output:
            None. Stores a fixture for each endpoint and resets metric mocks.

        """
        api.Metric.reset_mock()
        api.check_levels.reset_mock()
        self.responses = {
            "platform/info": {"hostName": "lab", "firmwareVersion": "FortiADC-VM v7.6.8,build0711",
                              "serialNumber": "demo", "systemUpTime": "1d, 2h, 3m, 4s"},
            "system_ha/brief_status": {"mode": "standalone", "cfg_sync_state": "N/A"},
            "system_interface": [{"mkey": "port1", "status": "up ", "availability": "UP", "password": "secret"},
                                 {"mkey": "port2", "status": "up ", "availability": "DOWN"}],
            "system_certificate_local": [{"mkey": "cert", "validto": "2056-01-18 19:14:07 PST", "status": "OK"}],
            "load_balance_virtual_server": [
                {"mkey": "A & B", "status": "enable", "availability": "HEALTHY", "content-routing": "enable",
                 "content-routing-list": "route1 route2 ", "address": "192.0.2.1", "port": "443 "},
                {"mkey": "disabled", "status": "disable"}],
            "load_balance_content_routing": [{"mkey": "route1", "pool": "blue"}, {"mkey": "route2", "pool": "red"}],
            "load_balance_pool": [{"mkey": "blue", "availability": "HEALTHY", "health_check": "enable",
                                   "pool_member": [{"mkey": "1", "real_server_id": "web", "port": "80",
                                                    "status": "enable", "health_check_inherit": "enable", "hc_status": "1"}]}],
            "slb/one_rs_status?key=A+%26+B&pool=blue&cr=route1&memberid=1": {
                "current_sessions": 0, "server_rtt": 1, "app_response": 12, "requests": 5,
                "in_bytes": 300, "out_bytes": 500, "total_sessions": 3, "private": "secret"},
            "platform/license_info": {"licenseStatus": "Trial License is in use.(Expire in 14 days 12 hours 15 mins)",
                                      "fortiguard": {"registration": "Please register", "loginId": "secret",
                                                     "AVDB": {"expire": "Unknown"}, "TEST": {"expire": "2020-01-01"}}},
            "fast_statis/get_devhw_history?req_range=0": [{"cpu_usage": 0, "mem_usage": 17, "disk_usage": 2}],
            "dashboard/get_security_vdom_history?count=1&req_range=0": {
                k: [{"event": 1, "other": 2}] for k in ("waf", "av", "ips", "ddos")},
            "fast_statis/get_if_history?interface=port1&range=0": {
                k: [5, 0] for k in "if_in if_out if_rx_pkts if_tx_pkts if_rx_errs if_tx_errs if_rx_drps if_tx_drps".split()},
        }
        for name in ("ADC%23TOTAL%23VS", "A+%26+B"):
            for key, fields in (("sessions", ("Concurrent Connections", "Connections per Second")),
                                ("throughput", ("Inbound Throughput", "Outbound Throughput"))):
                path = f"fast_statis/{key}_all?mkey={name}&count=1&pointsIntervalType=0"
                self.responses[path] = [{"legend": field, "data": [{"val": 0}]} for field in fields]

    def snapshot(self):
        """
        Collect and parse one fixture snapshot.

        Input:
            None.

        Output:
            Indexed section after checking that sensitive fields were excluded.

        """
        raw = json.dumps(agent["collect"](self.responses.__getitem__))
        self.assertNotIn("secret", raw)
        return parse([[raw]])

    def results(self, item):
        """
        Evaluate a service with default thresholds.

        Input:
            item: Service suffix without the product prefix.

        Output:
            List of state results excluding metric objects.

        """
        return [r for r in plugin.check_function("FortiADC " + item, plugin.check_default_parameters,
                                                self.snapshot()) if isinstance(r, SimpleNamespace)]

    def test_signature_age(self):
        """
        Check age boundaries and worst-state selection in a mixed signature inventory.

        Input:
            None.

        Output:
            None. Verifies thresholds, date handling and preservation of component details.

        """
        check = module["check_signatures"]
        today = datetime(2026, 12, 23).date()
        recent = ("GeoIP", "Signature version: 0044", "2026-12-23 09:30:00")
        old = ("Antivirus", "Engine version: 1", "2026-12-09")
        for date, state in (("2026-12-17", 0), ("2026-12-16", 1), ("2026-12-09", 2),
                            ("2026-12-24", 1), (None, 1), ("bad", 1), ("1969-12-31", 1)):
            result = check([recent, ("IPS", "Version: 2", date)], module["SIGNATURE_AGE"], today)
            self.assertEqual(result.state, state)
            self.assertIn("0044", result.details)
        mixed = [recent, old, ("IPS", "Version: 2", "2026-12-16")]
        result = check(mixed, module["SIGNATURE_AGE"], today)
        self.assertEqual(result.state, 2)
        self.assertIn("CRIT: Antivirus", result.summary)
        self.assertIn("WARN: IPS", result.summary)
        self.assertEqual(check(mixed, ("fixed", (15, 20)), today).state, 0)
        self.assertEqual(check(mixed, ("no_levels", None), today).state, 0)

    def test_ha_summary_serials(self):
        """
        Check FortiADC HA serial numbers from the brief status response.

        Input:
            None.

        Output:
            None. Checks distinct peer serials in the summary and details and handles missing peers.

        """
        ha = self.responses["system_ha/brief_status"]
        ha.update(mode="active-passive", members=[{"serial_number": "demo"}, {"serial_number": "PEER"},
                                                  {"serial_number": "PEER", "password": "secret"}])
        result, = self.results("System Summary")
        self.assertEqual(result.details.count("demo"), 1)
        self.assertEqual(result.details.count("PEER"), 1)
        self.assertIn("HA SN: PEER", result.summary)
        del ha["members"]
        self.assertIn("HA peer serial numbers: unavailable", self.results("System Summary")[0].details)

    def test_summary_sync_state(self):
        """
        Evaluate HA synchronization inside the FortiADC system overview.

        Input:
            None.

        Output:
            None. Checks sync severity, local role and unavailable HA data.

        """
        ha = self.responses["system_ha/brief_status"]
        ha.update(mode="active-passive", local_state="Primary")
        for value, expected in (("in-sync", 0), ("out-of-sync", 2), ("failed", 2), ("unknown", 3)):
            ha["cfg_sync_state"] = value
            result, = self.results("System Summary")
            self.assertEqual(result.state, expected)
            self.assertIn("Configuration sync: " + value, result.summary)
            self.assertIn("Local state: Primary", result.details)
        del self.responses["system_ha/brief_status"]
        result, = self.results("System Summary")
        self.assertEqual(result.state, 3)
        self.assertIn("Serial Number: demo", result.details)

    def test_discovery(self):
        """
        Check labeled system identity, uptime, host labels, filtering and resource metrics.

        Input:
            None.

        Output:
            None. Checks the summary serial number, label exclusions, API health and threshold calls.

        """
        section = self.snapshot()
        names = {s.item for s in plugin.discovery_function(section)}
        self.assertEqual(self.results("API")[0].state, 0)
        self.assertEqual(dict(labels(section))["fortinet/model"], "FAD-VM")
        self.assertIn("FortiADC System Summary", names)
        for field in ("Hostname", "Serial Number", "Platform Type", "HA Mode"):
            self.assertNotIn("FortiADC System " + field, names)
        self.assertNotIn("fortinet/hostname", dict(labels(section)))
        self.assertNotIn("fortinet/serial_number", dict(labels(section)))
        overview, = self.results("System Summary")
        self.assertEqual((overview.state, overview.summary), (0, "Hostname: lab, Platform Model: FortiADC-VM, SN: demo, HA: Standalone"))
        self.assertIn("Serial Number: demo", overview.details)
        self.assertEqual(self.results("System Version")[0].summary, "7.6.8")
        self.assertNotIn("FortiADC HA", names)
        self.assertIn("FortiADC Interface port1", names)
        self.assertNotIn("FortiADC Interface port2", names)
        self.assertNotIn("FortiADC Virtual Server disabled", names)
        self.assertNotIn("FortiADC License FortiGuard AVDB", names)
        self.results("Uptime")
        api.Metric.assert_called_with("uptime", 93784)
        self.results("Resources")
        self.assertEqual([c.args[0] for c in api.check_levels.call_args_list], [0, 2, 17])
        self.results("Interface port1")
        api.Metric.assert_called_with("fortiadc_tx_drops", 0)
        self.assertEqual(self.results("Security")[0].summary, "WAF: 3")

    def test_balancing(self):
        """
        Verify routing order, direct pools, unassigned backend groups and disabled health checks.

        Input:
            None.

        Output:
            None. Checks the compact virtual server summary, ignored availability and backend health.

        """
        self.responses["load_balance_virtual_server"][0]["availability"] = "UNHEALTHY"
        results = self.results("Virtual Server A & B")
        self.assertTrue(all(r.state == 0 for r in results))
        self.assertEqual([r.summary for r in results if r.summary], [
            "Status: Enabled", "Deployment Mode: Content Routing", "Virtual Server: A & B",
            "Content Routing: route1, route2", "Sessions: 0", "Connections/s: 0"])
        details = [r.details for r in results]
        self.assertIn("Content Routing: route1 → blue, route2 → red", details)
        self.assertIn("Inbound: 0", details)
        self.assertIn("Outbound: 0", details)
        self.responses["load_balance_virtual_server"][0].update({"content-routing": "disable", "pool": "direct"})
        self.assertIn("Server Pool: direct", [r.summary for r in self.results("Virtual Server A & B")])
        pool = self.responses["load_balance_pool"][0]
        pool["availability"] = "UNHEALTHY"
        names = {s.item for s in plugin.discovery_function(self.snapshot())}
        self.assertFalse(any(name.startswith("FortiADC Server Pool ") for name in names))
        self.assertIn("FortiADC Backend blue", names)
        pool["pool_member"][0]["hc_status"] = "0"
        self.assertEqual(self.results("Backend blue")[-1].state, 2)
        pool["health_check"] = "disable"
        self.assertEqual(self.results("Backend blue")[-1].state, 1)

    def test_backend_partial_outage(self):
        """
        Check how confirmed availability affects failed pool members.

        Input:
            None.

        Output:
            None. Verifies member states and the failed health check description.

        """
        down = dict(mkey="a", monitor="enable", hc_status="0", probe="ICMP")
        up = dict(down, mkey="b", hc_status=1)
        second_down = dict(down, mkey="c")
        for members, expected in (
            ([up, down], [0, 1]),
            ([down, second_down, up], [1, 1, 0]),
            ([down, second_down], [2, 2]),
            ([down, dict(up, monitor="disable")], [2, 1]),
            ([down, dict(up, hc_status=None)], [2, 3]),
        ):
            with self.subTest(expected=expected):
                results = list(module["check_backend"]("vs", members))
                self.assertEqual([result.state for result in results], expected)
                self.assertIn("Down, Health check: ICMP failed", results[members.index(down)].summary)

    def test_backend_statistics(self):
        """
        Exercise per-route statistics, shared pools, complete totals and partial failures.

        Input:
            None.

        Output:
            None. Verifies named probes, timing, metric isolation and health during API errors.

        """
        pool = self.responses["load_balance_pool"][0]
        pool["health_check_list"] = "LB_HLTHCK_ICMP "
        member = pool["pool_member"][0]
        member["hc_status"] = "0"
        item = "Backend A & B / blue"
        results = self.results(item)
        self.assertEqual(results[0].state, 2)
        self.assertEqual([r.summary for r in results], [
            "web:80 (Down, Health check: LB_HLTHCK_ICMP failed)", "Sessions: 0",
            "Server RTT: 1 ms", "Application response time: 12 ms"])
        self.assertIn("Requests: 5", results[0].details)
        api.Metric.assert_any_call("fortiadc_in_bytes", 300)
        api.Metric.assert_any_call("fortiadc_out_bytes", 500)
        api.Metric.assert_any_call("fortiadc_total_sessions", 3)
        self.responses["load_balance_virtual_server"].append({"mkey": "direct", "status": "enable", "pool": "blue"})
        member.update(health_check_inherit="disable", m_health_check="enable", m_health_check_list="HTTPS", hc_status="1")
        self.responses["slb/one_rs_status?key=direct&pool=blue&cr=&memberid=1"] = {"current_sessions": 9}
        self.assertEqual(self.results("Backend direct / blue")[1].summary, "Sessions: 9")
        self.assertEqual(self.results(item)[1].summary, "Sessions: 0")
        pool["pool_member"].append(dict(member, mkey="2", real_server_id="second"))
        path = "slb/one_rs_status?key=A+%26+B&pool=blue&cr=route1&memberid=2"
        self.responses[path] = {"current_sessions": 4, "server_rtt": 8, "app_response": 2}
        results = self.results(item)
        self.assertIn("Health check: HTTPS", results[0].summary)
        self.assertEqual([r.summary for r in results[2:]], [
            "Sessions: 4", "Max Server RTT: 8 ms", "Max Application response time: 12 ms"])
        self.responses[path] = -56
        self.assertEqual(len(self.results(item)), 2)
        self.assertIn(path, self.results("API")[0].summary)

    def test_grouped_members(self):
        """
        Verify grouped endpoints for routed and direct pools with different health states.

        Input:
            None.

        Output:
            None. Checks discovery, endpoint summaries and WARN for a partial outage.

        """
        members = self.responses["load_balance_pool"][0]["pool_member"]
        members.append(dict(members[0], mkey="2", real_server_id="192.0.2.2", hc_status="0"))
        self.responses["load_balance_virtual_server"][0]["pool"] = "blue"
        items = [s.item for s in plugin.discovery_function(self.snapshot()) if "Backend" in s.item]
        self.assertEqual(items, ["FortiADC Backend A & B / blue"])
        results = self.results("Backend A & B / blue")
        self.assertEqual([(r.state, r.summary) for r in results], [
            (0, "web:80 (Up, Health check: Enabled)"),
            (1, "192.0.2.2:80 (Down, Health check: Enabled)")])

    def test_certificate_filter_and_summaries(self):
        """
        Exercise factory certificate filtering, combined signatures and FortiWeb-style summaries.

        Input:
            None.

        Output:
            None. Verifies certificate filtering, registration exclusion, standalone sync details, labels and interface rates.

        """
        certs = self.responses["system_certificate_local"]
        certs.extend([dict(certs[0], mkey="factory", _nondeletable=1, _noneditable=1),
                      dict(certs[0], mkey="custom", _nondeletable=1, _noneditable=0)])
        self.responses["platform/license_info"]["fortiguard"]["AVDB"].update(version="1.00000", update_time="2026-12-21")
        self.responses["platform/license_info"]["fortiguard"]["AVEN"] = {"version": "7.0", "update_time": "2026-12-21"}
        names = {s.item for s in plugin.discovery_function(self.snapshot())}
        self.assertNotIn("FortiADC Certificate factory", names)
        self.assertIn("FortiADC Certificate custom", names)
        self.assertIn("FortiADC Certificate cert", names)
        self.assertEqual([r.summary for r in self.results("Certificate custom")], ["Certificate: OK"])
        self.assertEqual({n for n in names if n.startswith("FortiADC Signature")}, {"FortiADC Signatures"})
        result, = self.results("Signatures")
        self.assertIn("Engine version: 7.0", result.details)
        self.assertIn("Regular database: 1.00000", result.details)
        self.assertIn("Last update: 2026-12-21", result.details)
        self.assertNotIn("FortiADC Registration", names)
        self.assertIn("Configuration sync: Standalone", self.results("System Summary")[0].details)
        self.assertIn("HA: Standalone", self.results("System Summary")[0].summary)
        self.assertEqual(self.results("License VM")[0].summary, "License: Trial")
        self.responses["fast_statis/get_if_history?interface=port1&range=0"]["if_in"] = [800]
        with patch.object(api.render, "networkbandwidth", return_value="800 Bit/s") as render_rate:
            api.Metric.reset_mock()
            results = self.results("Interface port1")
            summaries = [r.summary for r in results if r.summary]
            render_rate.assert_any_call(100)
        self.assertIn("In: 800 Bit/s", summaries)
        self.assertIn("Out: 800 Bit/s", summaries)
        details = [r.details for r in results if not r.summary]
        for counter in ("packets", "errors", "drops"):
            for direction in ("RX", "TX"):
                label = f"{direction} {counter}"
                self.assertFalse(any(label in summary for summary in summaries))
                self.assertIn(f"{label}: 0.00/s", details)
                api.Metric.assert_any_call(f"fortiadc_{direction.lower()}_{counter}", 0)
        self.assertIn("Link: up", summaries)

    def test_lifetime(self):
        """
        Check time zone handling, subscription expiry and trial days.

        Input:
            None.

        Output:
            None. Verifies expiration instants, warning states and remaining lifetime metrics.

        """
        self.results("License VM")
        self.assertAlmostEqual(api.check_levels.call_args.args[0], 14.5 + 15 / 1440)
        self.assertEqual(self.results("License FortiGuard TEST")[0].state, 2)
        self.assertEqual(self.results("Certificate cert")[-1].state, 0)
        expiry = module["expiration"]("2027-03-19 19:24:52 PDT")
        self.assertEqual(expiry.astimezone(timezone.utc).isoformat(), "2027-03-20T02:24:52+00:00")
        self.responses["system_certificate_local"][0]["validto"] = "bad"
        self.assertEqual(self.results("Certificate cert")[-1].state, 3)

    def test_failures(self):
        """
        Distinguish unavailable optional data from a failed identity request.

        Input:
            None.

        Output:
            None. Verifies API warnings, missing services and required endpoint failures.

        """
        self.responses["fast_statis/get_devhw_history?req_range=0"] = -56
        del self.responses["load_balance_pool"]
        self.assertEqual(self.results("API")[0].state, 1)
        self.assertEqual(self.results("Resources")[0].state, 3)
        self.assertEqual(self.results("Sessions")[0].state, 0)
        del self.responses["platform/info"]
        with self.assertRaises(KeyError):
            self.snapshot()
