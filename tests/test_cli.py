import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from sudoerslint.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def write(directory, name, text):
    p = Path(directory) / name
    p.write_text(text, encoding="utf-8")
    return str(p)


class ExampleTests(unittest.TestCase):
    def test_bad_example_exits_1_and_reports_all_rules(self):
        code, out, _ = run([str(EXAMPLES / "bad_sudoers")])
        self.assertEqual(code, 1)
        for rule in ("SUDO001", "SUDO002", "SUDO003", "SUDO004", "SUDO005",
                     "SUDO006", "SUDO007", "SUDO008"):
            self.assertIn(rule, out)
        self.assertNotIn("SUDO900", out)

    def test_good_example_exits_0(self):
        code, out, _ = run([str(EXAMPLES / "good_sudoers")])
        self.assertEqual(code, 0)
        self.assertIn("INFO SUDO002", out)
        self.assertNotIn("MEDIUM", out)
        self.assertNotIn("HIGH", out)


class CliTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)

    def test_json_output(self):
        path = write(self.tmp_path, "sudoers", "alice ALL=(ALL) NOPASSWD: ALL\n")
        code, out, _ = run(["--json", path])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(data[path][0]["rule"], "SUDO001")
        self.assertEqual(data[path][0]["severity"], "high")
        self.assertEqual(data[path][0]["line"], 1)

    def test_format_json_option(self):
        path = write(self.tmp_path, "sudoers", "alice ALL=(root) /usr/bin/id\n")
        code, out, _ = run(["--format", "json", path])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {path: []})

    def test_fail_on_levels(self):
        path = write(self.tmp_path, "sudoers", "Defaults env_reset\nalice ALL=(root) /usr/bin/id\n")
        self.assertEqual(run([path])[0], 0)  # only low SUDO007
        self.assertEqual(run(["--fail-on", "low", path])[0], 1)
        high = write(self.tmp_path, "high", "Defaults !authenticate\n")
        self.assertEqual(run(["--fail-on", "high", high])[0], 1)
        info = write(self.tmp_path, "info", "root ALL=(ALL) ALL\n")
        self.assertEqual(run(["--fail-on", "high", info])[0], 0)
        self.assertEqual(run(["--fail-on", "info", info])[0], 1)

    def test_min_severity_filters_output(self):
        path = write(self.tmp_path, "sudoers", "root ALL=(ALL) ALL\nalice ALL=(ALL) NOPASSWD: ALL\n")
        _, out, _ = run(["--min-severity", "high", path])
        self.assertIn("SUDO001", out)
        self.assertNotIn("SUDO002", out)

    def test_directory_scan_follows_sudo_naming(self):
        d = self.tmp_path / "sudoers.d"
        d.mkdir()
        write(d, "10-ops", "alice ALL=(ALL) NOPASSWD: ALL\n")
        write(d, "README.txt", "this would not parse\n")
        write(d, "20-old~", "bob ALL=(ALL) NOPASSWD: ALL\n")
        (d / "subdir").mkdir()
        code, out, err = run(["--json", str(d)])
        data = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(list(data), [os.path.join(str(d), "10-ops")])
        self.assertIn("skipped", err)
        self.assertIn("README.txt", err)

        _, out, _ = run(["--json", "--all-files", str(d)])
        self.assertEqual(len(json.loads(out)), 3)

    def test_use_pty_in_main_file_covers_fragments(self):
        main_file = write(self.tmp_path, "sudoers", "Defaults use_pty\n")
        frag = write(self.tmp_path, "frag", "Defaults:alice !lecture\nalice ALL=(root) /usr/bin/id\n")
        _, out, _ = run(["--json", main_file, frag])
        self.assertEqual(json.loads(out)[frag], [])
        _, out, _ = run(["--json", frag])
        # scoped Defaults only: still no global Defaults, so no missing-use_pty finding
        self.assertEqual(json.loads(out)[frag], [])
        frag2 = write(self.tmp_path, "frag2", "Defaults env_reset\n")
        _, out, _ = run(["--json", frag2])
        self.assertEqual([f["rule"] for f in json.loads(out)[frag2]], ["SUDO007"])

    def test_missing_file_exits_2_without_hiding_others(self):
        good = write(self.tmp_path, "sudoers", "alice ALL=(ALL) NOPASSWD: ALL\n")
        code, out, err = run([str(self.tmp_path / "nope"), good])
        self.assertEqual(code, 2)
        self.assertIn("cannot read", err)
        self.assertIn("SUDO001", out)

    def test_clean_text_output(self):
        path = write(self.tmp_path, "sudoers", "alice ALL=(root) /usr/bin/id\n")
        code, out, _ = run([path])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_stdin_dash(self):
        from unittest import mock
        with mock.patch("sys.stdin", io.StringIO("deploy ALL=(root) NOPASSWD: ALL\n")):
            code, out, _ = run(["-", "--json"])
        self.assertEqual(code, 1)
        self.assertIn("SUDO001", [f["rule"] for f in json.loads(out)["-"]])


if __name__ == "__main__":
    unittest.main()
