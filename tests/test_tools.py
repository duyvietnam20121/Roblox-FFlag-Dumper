"""Tests for tools/*.py:  python -m unittest discover tests"""
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"


def dump(root, name, when, values, flags, offsets=None):
    path = root / name / "FFlags.json"
    path.parent.mkdir()
    path.write_text(json.dumps({
        "Meta": {"RobloxVersion": name, "GeneratedAt": when},
        "FFlagOffsets": offsets or {"FFlagList": "0x1", "ValueGetSet": "0x30"},
        "FFlags": flags,
        "Values": values,
    }), encoding="utf-8")
    return path


def run(script, *args):
    return subprocess.run([sys.executable, str(TOOLS / script), *map(str, args)],
                          capture_output=True, text=True, check=False)


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        values = {"Stable": 777, "Changing": 5, "Zero": 0, "Text": 0x61776572}
        self.old = dump(self.root, "version-a", "2026-11-01 00:00:00 UTC", values,
                        {"Stable": "0x10", "Gone": "0x18"})
        self.new = dump(self.root, "version-b", "2026-12-01 00:00:00 UTC", dict(values, Changing=6),
                        {"Stable": "0x20", "Fresh": "0x28"})

    def tearDown(self):
        self.tmp.cleanup()

    def test_pick_anchors_keeps_only_stable_integers(self):
        result = run("pick_anchors.py", self.root / "*" / "FFlags.json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--anchor Stable=777", result.stdout)
        self.assertNotIn("--anchor Changing", result.stdout)
        self.assertNotIn("--anchor Text", result.stdout)

    def test_pick_anchors_show_marks_changes(self):
        result = run("pick_anchors.py", self.old, self.new, "--show", "Stable", "Changing")
        lines = {line.split()[0]: line for line in result.stdout.splitlines() if line}
        self.assertNotIn("changed", lines["Stable"])
        self.assertIn("changed", lines["Changing"])

    def test_diff_dumps(self):
        result = run("diff_dumps.py", self.old, self.new)
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in ("Fresh", "Gone", "Changing: 5 -> 6", "RVA moved: 1", "Changed offsets: 0"):
            self.assertIn(expected, result.stdout)

    def test_diff_dumps_rejects_other_json(self):
        other = self.root / "other.json"
        other.write_text("{}", encoding="utf-8")
        self.assertNotEqual(run("diff_dumps.py", other, self.new).returncode, 0)


if __name__ == "__main__":
    unittest.main()
