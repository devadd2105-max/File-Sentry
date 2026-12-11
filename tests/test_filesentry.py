import os
import random
import tempfile
import unittest

from filesentry import compare, report, simulate, snapshot
from filesentry.__main__ import main


def day(attack=None, seed=3):
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as root:
        simulate.build(root, seed)
        base = snapshot.take(root)
        if attack:
            simulate.attack(root, attack, rng)
        return compare.compare(base, snapshot.take(root), root)[0]


class Attacks(unittest.TestCase):
    def test_every_attack_alone_is_caught_with_its_technique(self):
        for name, tid in simulate.ATTACKS.items():
            fs = day(name)
            self.assertTrue(any(f.technique == tid and f.severity in ("high", "medium") for f in fs), name)

    def test_quiet_when_nothing_changes(self):
        self.assertEqual(day(), [])

    def test_ssh_key_shows_count(self):
        f = [f for f in day("ssh-key") if f.technique == "T1098.004"][0]
        self.assertEqual((f.severity, f.evidence), ("high", "1 new key(s) allowed to sign in."))


class Rules(unittest.TestCase):
    def test_temp_rule_ignores_comments_and_variables(self):
        self.assertEqual(compare.suspicious('# uses /tmp/x\nDIR="/tmp/$1"\n'), [])
        self.assertTrue(compare.suspicious("ExecStart=/dev/shm/.k"))
        self.assertTrue(compare.suspicious("*/5 * * * * root /tmp/.u"))

    def test_gzip_backup_is_not_ransomware(self):
        self.assertFalse(compare.high_entropy_unknown({"entropy": 7.9, "magic": "1f8b0800"}))
        self.assertTrue(compare.high_entropy_unknown({"entropy": 7.9, "magic": "a1b2c3d4"}))

    def test_shadow_text_not_kept(self):
        with tempfile.TemporaryDirectory() as root:
            simulate.build(root, 1)
            snap = snapshot.take(root)
        self.assertNotIn("etc/shadow", snap["text"])
        self.assertIn("etc/passwd", snap["text"])


class Cli(unittest.TestCase):
    def test_baseline_check_and_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "m")
            simulate.build(root, 5)
            b = os.path.join(d, "b.json.gz")
            self.assertEqual(main(["baseline", root, "-o", b]), 0)
            self.assertEqual(main(["check", root, b, "--format", "json"]), 0)
            simulate.attack(root, "webshell", random.Random(1))
            self.assertEqual(main(["check", root, b, "--format", "json"]), 1)
            fs, _ = compare.compare(snapshot.load(b), snapshot.take(root), root)
        line = report.as_alerts(fs, "pc1").splitlines()[0]
        self.assertIn('"layer": "endpoint"', line)
        self.assertIn('"technique": "T1505.003"', line)


if __name__ == "__main__":
    unittest.main()
