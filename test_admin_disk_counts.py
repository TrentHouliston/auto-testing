import unittest

from scripts.admin_disk_counts import check_info


class DiskCountTests(unittest.TestCase):
    def setUp(self):
        self.hosts = [f"node{i}:9000" for i in range(4)]
        self.servers = [
            {"endpoint": host, "state": "offline" if i == 1 else "online", "drives": [
                {"endpoint": f"http://{host}/disk{d}", "state": "offline" if i == 1 else "ok"}
                for d in range(4)]}
            for i, host in enumerate(self.hosts)
        ]
        self.drives = {drive["endpoint"] for server in self.servers for drive in server["drives"]}
        self.info = {"backend": {"onlineDisks": 12, "offlineDisks": 4, "unknownDisks": 0}, "servers": self.servers}

    def test_stopped_peer_owns_four_offline_drives(self):
        self.assertEqual(check_info(self.info, self.drives, self.hosts[1]), (12, 4, 0))

    def test_zero_offline_total_despite_four_offline_rows(self):
        self.info["backend"]["offlineDisks"] = 0
        with self.assertRaisesRegex(ValueError, "Expected disk counts"):
            check_info(self.info, self.drives, self.hosts[1])

    def test_correct_counts_but_wrong_offline_drive(self):
        self.servers[1]["drives"][0]["state"] = "ok"
        self.servers[0]["drives"][0]["state"] = "offline"
        with self.assertRaisesRegex(ValueError, "Expected drive states"):
            check_info(self.info, self.drives, self.hosts[1])
