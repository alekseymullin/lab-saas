"""Offline negative controls for the acceptance predicates."""
import copy
import json
import unittest
from unittest.mock import patch

from inventory import ES_MAC
from render import ROOT
from traffic import counts, ready_mac
from verify import ead_ok, exact, lacp
from qos import valid_load


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((ROOT / "evidence/final/final.json").read_bytes())["results"]

    def sample(self, name):
        return copy.deepcopy(self.data[name]["evidence"])

    def test_duplicates_cannot_replace_a_missing_packet(self):
        self.assertFalse(exact(counts([1, 1, 2], 3)))
        with self.assertRaises(ValueError):
            counts([0, 1, 3], 3)

    def test_fdb_must_reference_this_group(self):
        state = self.sample("MH04")
        self.assertTrue(ready_mac(state))
        state["group"]["id"] += 1
        self.assertFalse(ready_mac(state))

    def test_member_and_destination_must_match(self):
        for key, value in (("id", 1), ("gateway", "10.255.0.14")):
            state = self.sample("MH04")
            state["members"][0][key] = value
            self.assertFalse(ready_mac(state))

    def test_missing_ead_from_one_pe(self):
        text = self.sample("MH03")["1"]
        self.assertTrue(ead_ok(text))
        self.assertFalse(ead_ok(text.replace(" RD 10.255.0.12:10110", " RD 10.255.0.12:10111")))
        self.assertFalse(ead_ok(text.replace("[4294967295]", "[100]")))

    def test_lacp_ignores_timeout_bit_but_requires_forwarding_and_both_members(self):
        text = self.sample("LACP1")["bond"]
        for pattern, replacement, expected in (("port state: 63", "port state: 61", True),
                                                ("port state: 63", "port state: 31", False),
                                                ("port state: 63", "port state: 127", False),
                                                ("Slave Interface: eth2", "Slave Interface: eth1", False)):
            self.assertIn(pattern, text)
            with patch("verify.ns", return_value=text.replace(pattern, replacement, 1)):
                self.assertEqual(lacp("srv-1", ES_MAC)[0], expected)

    def test_drain_requires_eth1_as_the_only_forwarding_port(self):
        from failures import client_on_first_port

        state = {"mii_status": "UP", "ad_actor_oper_port_state": 63, "ad_partner_oper_port_state": 61}
        port = {"ifname": "eth1", "linkinfo": {"info_slave_data": state}}
        for ports, expected in (([port], True), ([port, dict(port, ifname="eth2")], False),
                                ([dict(port, ifname="eth2")], False)):
            with patch("failures.ns", return_value=json.dumps(ports)):
                self.assertEqual(bool(client_on_first_port()), expected)
        state["ad_partner_oper_port_state"] = 31
        with patch("failures.ns", return_value=json.dumps([port])):
            self.assertIsNone(client_on_first_port())

    def test_rejoin_respects_existing_master(self):
        from failures import rejoin_client_port

        with patch("failures.ns", return_value='[{"master":"unexpected"}]') as command:
            with self.assertRaises(RuntimeError):
                rejoin_client_port()
            self.assertEqual(command.call_count, 1)
        with patch("failures.ns", side_effect=['[{}]', "", "", ""]) as command:
            rejoin_client_port()
            changes = [c.args for c in command.call_args_list[1:]]
            self.assertEqual(changes, [("srv-1", "ip", "link", "set", "dev", "eth2", *args)
                                       for args in (("down",), ("master", "bond0"), ("up",))])

    def test_wrong_priority_or_counter_is_not_the_control(self):
        trial = self.sample("Q02")["normal"]
        self.assertTrue(valid_load(trial, False))
        self.assertFalse(valid_load(trial, True))
        trial["flows"][0]["queue_delta"]["drops"] += 1
        self.assertFalse(valid_load(trial, False))


if __name__ == "__main__":
    unittest.main()
