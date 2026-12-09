import time
import unittest
from unittest import mock

import support

import app as app_mod
from core import db


class ApiTest(unittest.TestCase):
    def setUp(self):
        support.reset_db()
        self.app = app_mod.create_app(False)
        self.client = self.app.test_client()

    def _host(self, ip, online):
        now = time.time()
        with db.transaction() as conn:
            conn.execute(
                """INSERT INTO hosts(vlan_id, ip, mac, online, first_seen, last_seen)
                   VALUES(1, ?, ?, ?, ?, ?)""",
                (ip, "aa:bb:cc:dd:ee:01", online, now, now))

    def test_unknown_api_route_returns_json_404(self):
        res = self.client.get("/api/nope")
        self.assertEqual(res.status_code, 404)
        self.assertFalse(res.get_json()["ok"])

    def test_bad_interval_returns_400_json(self):
        with mock.patch.object(app_mod.vlan_mod, "create",
                               return_value=("eth1.2099", "c", 1)):
            res = self.client.post("/api/vlans", json={
                "name": "x", "vid": 2099, "parent": "eth1",
                "subnet": "10.9.9.0/24", "probe_ip": "10.9.9.2",
                "scan_interval": "abc"})
        self.assertEqual(res.status_code, 400)
        self.assertIn("整数", res.get_json()["message"])

    def test_parent_must_not_be_subinterface(self):
        res = self.client.post("/api/vlans", json={
            "name": "x", "vid": 2099, "parent": "eth1.10",
            "subnet": "10.9.9.0/24", "probe_ip": "10.9.9.2"})
        self.assertEqual(res.status_code, 400)

    def test_json_array_body(self):
        res = self.client.post("/api/vlans", data="[1,2]", content_type="application/json")
        self.assertEqual(res.status_code, 400)
        self.assertFalse(res.get_json()["ok"])

    def test_hosts_online_filters(self):
        support.add_vlan()
        self._host("10.0.0.1", 1)
        self._host("10.0.0.2", 0)
        self.assertEqual(len(self.client.get("/api/hosts?online=all").get_json()["data"]), 2)
        self.assertEqual(len(self.client.get("/api/hosts?online=1").get_json()["data"]), 1)
        self.assertEqual(len(self.client.get("/api/hosts?online=0").get_json()["data"]), 1)

    def test_hosts_like_escape(self):
        support.add_vlan()
        self._host("10.0.0.1", 1)
        with db.transaction() as conn:
            conn.execute("UPDATE hosts SET hostname='100%_pc' WHERE ip='10.0.0.1'")
        self.assertEqual(len(self.client.get("/api/hosts?q=100%25_").get_json()["data"]), 1)
        self.assertEqual(len(self.client.get("/api/hosts?q=10.0.0.9").get_json()["data"]), 0)

    def test_delete_vlan_cascades(self):
        vid = support.add_vlan(managed=0)
        before = db.query_one("SELECT COUNT(*) c FROM vlans")["c"]
        with db.transaction() as conn:
            conn.execute(
                """INSERT INTO neighbors(vlan_id, iface, protocol, system_name,
                       mgmt_ip, port_id, first_seen, last_seen)
                   VALUES(?, 'eth1.10', 'lldp', 'SW', '', '', 0, 0)""", (vid,))
        with mock.patch.object(app_mod.vlan_mod, "remove", return_value=(True, "")):
            res = self.client.delete("/api/vlans/%d" % vid)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM neighbors")["c"], 0)
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM vlans")["c"], before - 1)

    def test_delete_failure_keeps_record(self):
        vid = support.add_vlan()
        before = db.query_one("SELECT COUNT(*) c FROM vlans")["c"]
        with mock.patch.object(app_mod.vlan_mod, "remove", return_value=(False, "boom")):
            res = self.client.delete("/api/vlans/%d" % vid)
        self.assertEqual(res.status_code, 500)
        self.assertEqual(db.query_one("SELECT COUNT(*) c FROM vlans")["c"], before)
        self.assertEqual(db.query_one("SELECT enabled FROM vlans WHERE id=?", (vid,))["enabled"], 0)

    def test_trigger_scan_does_not_enable(self):
        vid = support.add_vlan(enabled=0)
        res = self.client.post("/api/vlans/%d/scan" % vid)
        self.assertEqual(res.status_code, 200)
        row = db.query_one("SELECT enabled, last_scan_at FROM vlans WHERE id=?", (vid,))
        self.assertEqual(row["enabled"], 0)
        self.assertIsNone(row["last_scan_at"])

    def test_neighbor_summary_respects_online(self):
        support.add_vlan()
        with db.transaction() as conn:
            for name, online in (("on", 1), ("off", 0)):
                conn.execute(
                    """INSERT INTO neighbors(vlan_id, iface, protocol, system_name,
                           mgmt_ip, port_id, online, first_seen, last_seen)
                       VALUES(1, 'eth1.10', 'lldp', ?, '', '', ?, 0, 0)""", (name, online))
        data = self.client.get("/api/neighbors/summary?online=1").get_json()["data"]
        self.assertEqual([d["system_name"] for d in data], ["on"])

    def test_settings_accepts_string_bool(self):
        self.client.put("/api/settings", json={"sound": "0"})
        self.assertFalse(self.client.get("/api/settings").get_json()["data"]["sound"])
        self.client.put("/api/settings", json={"sound": "1"})
        self.assertTrue(self.client.get("/api/settings").get_json()["data"]["sound"])

    def test_events_negative_limit(self):
        self.assertEqual(self.client.get("/api/events?limit=-1").status_code, 200)

    def test_neighbor_scan_bad_vlan_id(self):
        res = self.client.post("/api/neighbors/scan", json={"vlan_id": "abc"})
        self.assertEqual(res.status_code, 400)

    def test_overview_range_fallback(self):
        body = self.client.get("/api/overview?range=bogus").get_json()
        self.assertEqual(body["data"]["trend_range"], "1h")
        self.assertEqual(self.client.get("/api/overview?range=24h")
                         .get_json()["data"]["trend_range"], "24h")

    def test_hosts_pagination_total(self):
        support.add_vlan()
        for i in range(5):
            self._host("10.0.1.%d" % (i + 1), 1)
        body = self.client.get("/api/hosts?online=all&limit=2&offset=2").get_json()
        self.assertEqual(body["total"], 5)
        self.assertEqual(body["offset"], 2)
        self.assertEqual(len(body["data"]), 2)

    def test_conflicts_filter_and_paging(self):
        support.add_vlan()
        now = time.time()
        with db.transaction() as conn:
            for ip in ("10.0.2.1", "10.0.2.2"):
                conn.execute(
                    """INSERT INTO conflicts(vlan_id, ip, macs, status, first_seen, last_seen)
                       VALUES(1, ?, '["aa"]', 'open', ?, ?)""", (ip, now, now))
        body = self.client.get("/api/conflicts?status=open&q=10.0.2.1").get_json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["data"][0]["ip"], "10.0.2.1")

    def test_health_reports_scan_mode(self):
        body = self.client.get("/api/health").get_json()["data"]
        self.assertIn(body["scan_mode"], ("full", "kernel", "raw", "arp-scan", "none"))
        # 有 ip 命令时内核通道应可用，不能因为缺 arp-scan 就报不可用
        with mock.patch.object(app_mod.scanner, "binary", return_value=None), \
                mock.patch.object(app_mod.scanner.shutil, "which", return_value="/usr/sbin/ip"):
            mode = app_mod.scanner.scan_mode()
        self.assertIn(mode, ("full", "kernel"))

    def test_hosts_attach_device_info_and_source_filter(self):
        now = time.time()
        with db.transaction() as conn:
            conn.execute(
                """INSERT INTO hosts(vlan_id, ip, mac, online, first_seen, last_seen)
                   VALUES(1, '10.7.7.1', 'aa:bb:cc:00:00:99', 1, ?, ?)""", (now, now))
            conn.execute(
                """INSERT INTO hosts(vlan_id, ip, mac, online, first_seen, last_seen)
                   VALUES(1, '10.7.7.2', 'aa:bb:cc:00:00:98', 1, ?, ?)""", (now, now))
            conn.execute(
                """INSERT INTO neighbors(vlan_id, iface, protocol, src_mac, system_name,
                                         os_type, platform, port_id, online, first_seen, last_seen)
                   VALUES(1, 'eth1', 'lldp', 'aa:bb:cc:00:00:99', 'sw-core',
                          'Comware', 'S5130', 'GE1/0/1', 1, ?, ?)""", (now, now))

        body = self.client.get("/api/hosts?online=all&q=10.7.7.1").get_json()
        dev = body["data"][0]["device"]
        self.assertEqual(dev["system_name"], "sw-core")
        self.assertEqual(dev["platform"], "S5130")
        self.assertEqual(dev["ports"][0]["port_id"], "GE1/0/1")

        filtered = self.client.get("/api/hosts?online=all&source=device").get_json()
        ips = [r["ip"] for r in filtered["data"]]
        self.assertIn("10.7.7.1", ips)
        self.assertNotIn("10.7.7.2", ips)
        self.assertTrue(all("device" in r for r in filtered["data"]))

    def test_events_level_and_paging(self):
        base = self.client.get("/api/events").get_json()["total"]
        now = time.time()
        with db.transaction() as conn:
            for lvl in ("critical", "warning", "info"):
                conn.execute(
                    "INSERT INTO events(ts,level,type,message) VALUES(?,?,?,?)",
                    (now, lvl, "t", lvl))
        body = self.client.get("/api/events?level=warning").get_json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["data"][0]["level"], "warning")
        paged = self.client.get("/api/events?level=all&limit=2&offset=1").get_json()
        self.assertEqual(paged["total"], base + 3)
        self.assertEqual(len(paged["data"]), 2)


if __name__ == "__main__":
    unittest.main()
