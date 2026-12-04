import unittest

from sudoerslint.core import audit_text


def found(text, rule, **kw):
    return [f for f in audit_text(text, **kw) if f.rule == rule]


class Sudo001NopasswdAllTests(unittest.TestCase):
    def test_nopasswd_all_is_high(self):
        fs = found("alice ALL=(ALL) NOPASSWD: ALL\n", "SUDO001")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "high")
        self.assertEqual(fs[0].line, 1)

    def test_nopasswd_all_for_admin_group_is_still_high(self):
        fs = found("%sudo ALL=(ALL:ALL) NOPASSWD: ALL\n", "SUDO001")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "high")

    def test_nopasswd_all_via_cmnd_alias(self):
        text = "Cmnd_Alias EVERYTHING = ALL\nalice ALL = NOPASSWD: EVERYTHING\n"
        self.assertTrue(found(text, "SUDO001"))

    def test_nopasswd_all_as_non_root_is_medium(self):
        fs = found("alice ALL=(www-data) NOPASSWD: ALL\n", "SUDO001")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "medium")

    def test_nopasswd_specific_command_not_sudo001(self):
        self.assertFalse(found("alice ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx\n", "SUDO001"))

    def test_passwd_tag_cancels_nopasswd(self):
        text = "alice ALL=(root) NOPASSWD: /usr/bin/id, PASSWD: ALL\n"
        self.assertFalse(found(text, "SUDO001"))
        self.assertTrue(found(text, "SUDO002"))


class Sudo002FullPrivilegesTests(unittest.TestCase):
    def test_full_privileges_for_user_is_medium(self):
        fs = found("alice ALL=(ALL:ALL) ALL\n", "SUDO002")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "medium")

    def test_full_privileges_for_admin_groups_is_info(self):
        text = "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL\n%admin ALL=(ALL) ALL\n"
        fs = found(text, "SUDO002")
        self.assertEqual(len(fs), 4)
        self.assertTrue(all(f.severity == "info" for f in fs))

    def test_full_privileges_for_everyone_is_high(self):
        fs = found("ALL ALL=(ALL) ALL\n", "SUDO002")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "high")

    def test_user_alias_is_expanded(self):
        fs = found("User_Alias ADMINS = %wheel, root\nADMINS ALL=(ALL) ALL\n", "SUDO002")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "info")

    def test_default_runas_is_root(self):
        self.assertTrue(found("alice ALL = ALL\n", "SUDO002"))

    def test_all_as_other_user_not_sudo002(self):
        self.assertFalse(found("alice ALL=(www-data) ALL\n", "SUDO002"))
        self.assertFalse(found("alice ALL=(:adm) ALL\n", "SUDO002"))

    def test_specific_commands_not_sudo002(self):
        self.assertFalse(found("alice ALL=(ALL) /usr/bin/id\n", "SUDO002"))


class Sudo003WildcardTests(unittest.TestCase):
    def test_wildcard_in_arguments(self):
        fs = found("alice ALL=(root) /bin/cat /var/log/*\n", "SUDO003")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "medium")

    def test_wildcard_in_path_and_alias_definition(self):
        self.assertTrue(found("alice ALL=(root) /usr/local/bin/*\n", "SUDO003"))
        fs = found("Cmnd_Alias LOGS = /usr/bin/tail -f /var/log/*\n", "SUDO003")
        self.assertTrue(fs)
        self.assertIn("Cmnd_Alias LOGS", fs[0].message)

    def test_directory_command_is_flagged(self):
        self.assertTrue(found("alice ALL=(root) /usr/local/sbin/\n", "SUDO003"))

    def test_no_wildcard_not_flagged(self):
        self.assertFalse(found("alice ALL=(root) /bin/cat /var/log/syslog\n", "SUDO003"))

    def test_negated_wildcard_not_flagged(self):
        self.assertFalse(found("alice ALL=(root) /usr/bin/passwd, !/usr/bin/passwd *root*\n", "SUDO003"))


class Sudo004ShellEscapeTests(unittest.TestCase):
    def test_shell_and_editor_and_interpreter_flagged(self):
        text = "alice ALL=(root) /bin/bash, /usr/bin/vim /etc/hosts, /usr/bin/python3.11, /usr/bin/find\n"
        fs = found(text, "SUDO004")
        self.assertEqual(len(fs), 4)
        self.assertTrue(all(f.severity == "high" for f in fs))
        self.assertIn("GTFOBins", fs[0].message)

    def test_escape_command_inside_cmnd_alias(self):
        fs = found("Cmnd_Alias PAGERS = /usr/bin/less, /usr/bin/more\n", "SUDO004")
        self.assertEqual(len(fs), 2)

    def test_safe_commands_not_flagged(self):
        text = "alice ALL=(root) /usr/bin/systemctl restart nginx, sudoedit /etc/hosts, /usr/bin/lessecho\n"
        self.assertFalse(found(text, "SUDO004"))

    def test_negated_escape_command_not_flagged(self):
        self.assertFalse(found("alice ALL=(root) ALL, !/bin/bash\n", "SUDO004"))


class Sudo005AuthenticateTests(unittest.TestCase):
    def test_not_authenticate_global_and_scoped(self):
        fs = found("Defaults !authenticate\nDefaults:bob !authenticate\n", "SUDO005")
        self.assertEqual([f.line for f in fs], [1, 2])
        self.assertTrue(all(f.severity == "high" for f in fs))
        self.assertIn("Defaults:bob", fs[1].message)

    def test_authenticate_enabled_not_flagged(self):
        self.assertFalse(found("Defaults authenticate\n", "SUDO005"))
        self.assertFalse(found("Defaults !!authenticate\n", "SUDO005"))


class Sudo006EnvironmentTests(unittest.TestCase):
    def test_not_env_reset(self):
        fs = found("Defaults !env_reset\n", "SUDO006")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "high")

    def test_env_keep_ld_preload_and_library_path(self):
        self.assertTrue(found('Defaults env_keep += "LD_PRELOAD"\n', "SUDO006"))
        self.assertTrue(found("Defaults env_keep=LD_LIBRARY_PATH\n", "SUDO006"))
        self.assertTrue(found('Defaults env_keep += "HOME LD_*"\n', "SUDO006"))

    def test_setenv_default_and_tag(self):
        # sudoers(5): with setenv/SETENV, variables set on the command line
        # bypass env_check, env_delete and env_keep.
        self.assertTrue(found("Defaults setenv\n", "SUDO006"))
        self.assertTrue(found("Defaults:alice setenv\n", "SUDO006"))
        fs = found("alice ALL=(root) SETENV: /opt/backup.sh\n", "SUDO006")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity, "high")
        # the tag carries over to the following commands on the line
        self.assertEqual(len(found("alice ALL=(root) SETENV: /bin/true, /opt/backup.sh\n", "SUDO006")), 2)

    def test_nosetenv_not_flagged(self):
        self.assertFalse(found("Defaults !setenv\n", "SUDO006"))
        self.assertFalse(found("alice ALL=(root) NOSETENV: /opt/backup.sh\n", "SUDO006"))
        # NOSETENV cancels the carried-over SETENV tag for later commands
        fs = found("alice ALL=(root) SETENV: /bin/true, NOSETENV: /opt/a.sh\n", "SUDO006")
        self.assertEqual(len(fs), 1)
        self.assertIn("/bin/true", fs[0].message)

    def test_safe_env_settings_not_flagged(self):
        text = ('Defaults env_reset\n'
                'Defaults env_keep += "COLORS DISPLAY HOSTNAME"\n'
                'Defaults env_keep -= "LD_PRELOAD"\n')
        self.assertFalse(found(text, "SUDO006"))


class Sudo007UsePtyTests(unittest.TestCase):
    def test_missing_use_pty_reported(self):
        fs = found("Defaults env_reset\n", "SUDO007")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "low")
        self.assertIsNone(fs[0].line)

    def test_explicit_not_use_pty_reported(self):
        fs = found("Defaults use_pty\nDefaults:alice !use_pty\n", "SUDO007")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].line, 2)

    def test_use_pty_set_not_reported(self):
        self.assertFalse(found("Defaults env_reset\nDefaults use_pty\n", "SUDO007"))

    def test_fragment_without_defaults_not_reported(self):
        self.assertFalse(found("alice ALL=(root) /usr/bin/id\n", "SUDO007"))

    def test_use_pty_assumed_from_other_file(self):
        self.assertFalse(found("Defaults env_reset\n", "SUDO007", assume_use_pty=True))


class Sudo008IncludeTests(unittest.TestCase):
    def test_includes_reported_as_info(self):
        text = "#includedir /etc/sudoers.d\n@include /etc/sudoers.local\n"
        fs = found(text, "SUDO008")
        self.assertEqual([f.line for f in fs], [1, 2])
        self.assertTrue(all(f.severity == "info" for f in fs))

    def test_comment_mentioning_include_not_reported(self):
        self.assertFalse(found("# see #includedir below\n#include_not_really\n", "SUDO008"))


class GeneralTests(unittest.TestCase):
    def test_unparseable_line_is_info(self):
        fs = found("this is not sudoers\n", "SUDO900")
        self.assertTrue(fs)
        self.assertEqual(fs[0].severity, "info")

    def test_clean_file_has_no_findings(self):
        text = ("Defaults env_reset\nDefaults use_pty\n"
                "alice ALL=(root) /usr/bin/systemctl restart nginx\n")
        self.assertEqual(audit_text(text), [])

    def test_findings_sorted_by_severity(self):
        text = "#includedir /etc/sudoers.d\nalice ALL=(ALL) NOPASSWD: ALL\n"
        sev = [f.severity for f in audit_text(text)]
        self.assertEqual(sev, ["high", "info"])


if __name__ == "__main__":
    unittest.main()
