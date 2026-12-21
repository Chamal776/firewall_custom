"""DoS policy persistence, fail-closed input checks, and counter parsing."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import app
import firewallctl


class DoSProtectionTests(unittest.TestCase):
    def test_persisted_profile_preserves_existing_access_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "policy.json"
            nft = root / "nftables.conf"
            mac = "02:11:22:33:44:55"
            state.write_text(json.dumps({"mode": "observe", "approved": [mac], "blocked": [], "rules": []}))
            nft.write_text("previous rules")
            commands = []

            def fake_run(*args):
                commands.append(args)
                return SimpleNamespace(stdout="table bridge firewallcentral {}")

            real_temporary = tempfile.NamedTemporaryFile
            def local_temporary(*args, **kwargs):
                kwargs['dir'] = str(root)
                return real_temporary(*args, **kwargs)
            with patch.object(firewallctl, "STATE", state), patch.object(firewallctl, "NFT", nft), \
                    patch.object(firewallctl, "run", side_effect=fake_run), \
                    patch.object(firewallctl.tempfile, "NamedTemporaryFile", side_effect=local_temporary):
                result = firewallctl.command(["set-dos", {"enabled": True, "profile": "balanced"}])
                self.assertEqual(result["approved"], [mac])
                self.assertTrue(json.loads(state.read_text())["dos"]["enabled"])
                self.assertIn('comment "aegira:dos:syn"', nft.read_text())
                self.assertIn('comment "aegira:dos:udp"', nft.read_text())
                self.assertIn(("nft", "-c", "-f", commands[1][-1]), commands)
                firewallctl.command(["set-dos", {"enabled": False, "profile": "balanced"}])
                self.assertNotIn("dos_syn_by_mac", nft.read_text())

    def test_rejects_invalid_settings_without_applying(self):
        with patch.object(firewallctl, "apply") as apply:
            with self.assertRaises(ValueError):
                firewallctl.command(["set-dos", {"enabled": "yes", "profile": "strict"}])
            apply.assert_not_called()

    def test_drop_counts_read_from_kernel_rule_comments(self):
        sample = {"nftables": [
            {"rule": {"comment": "aegira:dos:syn", "expr": [{"counter": {"packets": 12}}]}},
            {"rule": {"comment": "aegira:dos:udp", "expr": [{"counter": {"packets": 9}}]}},
        ]}
        with patch.object(app.subprocess, "run", return_value=SimpleNamespace(stdout=json.dumps(sample))):
            self.assertEqual(app.dos_counters(), {"syn": 12, "udp": 9})


if __name__ == "__main__":
    unittest.main()
