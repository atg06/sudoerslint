import os
import tempfile
import unittest

from sudoerslint.core import audit_text, parse_sudoers


class ParserTests(unittest.TestCase):
    def test_comments_and_blank_lines_ignored(self):
        cfg = parse_sudoers("# comment\n\n   # indented comment\nalice ALL=(root) /usr/bin/id # trailing\n")
        self.assertFalse(cfg.errors)
        self.assertEqual(len(cfg.user_specs), 1)
        self.assertEqual(cfg.user_specs[0].commands[0].command, "/usr/bin/id")

    def test_numeric_uid_is_not_a_comment(self):
        cfg = parse_sudoers("#1000 ALL=(#0) /usr/bin/id\n")
        self.assertFalse(cfg.errors)
        self.assertEqual(cfg.user_specs[0].users, ["#1000"])

    def test_line_continuation_keeps_first_line_number(self):
        text = "# header\nalice ALL=(root) /usr/bin/id, \\\n    /bin/cat /var/log/*\n"
        cfg = parse_sudoers(text)
        self.assertFalse(cfg.errors)
        spec = cfg.user_specs[0]
        self.assertEqual(spec.line, 2)
        self.assertEqual([c.command for c in spec.commands], ["/usr/bin/id", "/bin/cat /var/log/*"])
        self.assertEqual([f.line for f in audit_text(text) if f.rule == "SUDO003"], [2])

    def test_runas_and_tags_carry_over(self):
        cfg = parse_sudoers("alice ALL=(www-data) NOPASSWD: NOEXEC: /a, /b, (root) PASSWD: /c\n")
        a, b, c = cfg.user_specs[0].commands
        self.assertEqual(a.runas, "www-data")
        self.assertEqual(b.runas, "www-data")
        self.assertTrue({"NOPASSWD", "NOEXEC"} <= b.tags)
        self.assertEqual(c.runas, "root")
        self.assertIn("PASSWD", c.tags)
        self.assertNotIn("NOPASSWD", c.tags)

    def test_multiple_users_hosts_and_host_sections(self):
        cfg = parse_sudoers("alice, bob  web1, web2 = /usr/bin/id : db1 = NOPASSWD: /usr/bin/uptime\n")
        self.assertFalse(cfg.errors)
        spec = cfg.user_specs[0]
        self.assertEqual(spec.users, ["alice", "bob"])
        self.assertEqual(spec.hosts, ["web1", "web2"])
        self.assertEqual([c.command for c in spec.commands], ["/usr/bin/id", "/usr/bin/uptime"])

    def test_options_and_digest_are_skipped(self):
        cfg = parse_sudoers("alice ALL=(root) CWD=/tmp TIMEOUT=5m sha256:abcdef /usr/bin/id\n")
        self.assertFalse(cfg.errors)
        self.assertEqual(cfg.user_specs[0].commands[0].command, "/usr/bin/id")

    def test_escaped_characters_in_arguments(self):
        cfg = parse_sudoers(r"alice ALL=(root) /bin/echo a\,b\:c\=d" + "\n")
        self.assertFalse(cfg.errors)
        self.assertEqual(len(cfg.user_specs[0].commands), 1)

    def test_aliases_parsed_without_errors(self):
        text = ("User_Alias ADMINS = alice, bob : OPS = carol\n"
                "Runas_Alias OP = root, operator\n"
                "Host_Alias SERVERS = 10.0.0.0/8, web1\n"
                "Cmnd_Alias SVC = /usr/bin/systemctl restart nginx, \\\n"
                "                 /usr/bin/systemctl reload nginx\n"
                "Cmd_Alias PING = /bin/ping\n"
                "ADMINS SERVERS = (OP) SVC, PING\n")
        cfg = parse_sudoers(text)
        self.assertFalse(cfg.errors)
        self.assertEqual(set(cfg.aliases["user"]), {"ADMINS", "OPS"})
        self.assertEqual(set(cfg.aliases["cmnd"]), {"SVC", "PING"})
        self.assertEqual(len(cfg.aliases["cmnd"]["SVC"].commands), 2)
        self.assertEqual(audit_text(text), [])

    def test_defaults_variants(self):
        text = ('Defaults env_reset, !lecture\n'
                'Defaults:alice,bob timestamp_timeout=0\n'
                'Defaults@web1 log_output\n'
                'Defaults!/usr/bin/less noexec\n'
                'Defaults>root !set_logname\n'
                'Defaults secure_path="/usr/sbin:/usr/bin"\n')
        cfg = parse_sudoers(text)
        self.assertFalse(cfg.errors)
        names = [(d.binding, d.name, d.negated) for d in cfg.defaults]
        self.assertIn((":alice,bob", "timestamp_timeout", False), names)
        self.assertIn(("", "lecture", True), names)
        self.assertIn(("!/usr/bin/less", "noexec", False), names)
        self.assertIn((">root", "set_logname", True), names)

    def test_includes_are_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "other")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("alice ALL=(ALL) NOPASSWD: ALL\n")
            text = f"@include {target}\n"
            rules = [f.rule for f in audit_text(text)]
            self.assertEqual(rules, ["SUDO008"])

    def test_bom_and_crlf(self):
        cfg = parse_sudoers("﻿alice ALL=(root) /usr/bin/id\r\nbob ALL=(root) /usr/bin/id\r\n")
        self.assertFalse(cfg.errors)
        self.assertEqual(len(cfg.user_specs), 2)


if __name__ == "__main__":
    unittest.main()
