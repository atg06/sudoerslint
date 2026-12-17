# sudoerslint

Offline risk checker for sudoers files (`/etc/sudoers` and `/etc/sudoers.d/*`).
It reads local files, reports risky rules with a severity and line number,
and exits non-zero when it finds problems, so it fits in CI or config reviews.

- Python 3.10+, standard library only, no dependencies.
- Reads local files only. No network access, does not run `sudo` or `visudo`,
  does not change any file.

## What it does not do

- It does **not** validate sudoers syntax and is **not** a replacement for
  `visudo -c`. Always edit sudoers with `visudo` and check it with
  `visudo -c`. A file that sudoerslint reads without complaint may still be
  rejected by sudo.
- It does **not** follow `#include`, `#includedir`, `@include` or
  `@includedir`. These lines are reported as info (SUDO008); scan the
  included files or directories yourself (see Usage).
- It does not evaluate host lists, check which users actually exist, or
  decide whether a rule really matches a given user.

## Install

```sh
pip install git+https://github.com/atg06/sudoerslint
```

Or from a clone: `git clone https://github.com/atg06/sudoerslint && cd sudoerslint && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `sudoerslint` is not on PyPI. A package with the same name there is not ours; do not use `pip install sudoerslint`.

Without installing, run it from the project folder with `python -m sudoerslint`.

## Usage

```sh
sudoerslint                                  # checks /etc/sudoers
sudo sudoerslint /etc/sudoers /etc/sudoers.d # file and directory together
sudoerslint --json examples/bad_sudoers      # same as --format json
sudoerslint --min-severity medium sudoers    # hide low/info
sudoerslint --fail-on high sudoers           # exit 1 only for high findings
sudoerslint --all-files /etc/sudoers.d       # also names with '.' or '~'
sudo cat /etc/sudoers | sudoerslint -        # read standard input; the checker itself runs without root
```

`/etc/sudoers` is usually readable by root only; reading it needs the same
rights as `cat /etc/sudoers`. You can also copy the files elsewhere and scan
the copies.

When a directory is given, its regular files are scanned (not recursively).
Like sudo's `#includedir`, names that contain a `.` or end with `~` are
skipped and listed on stderr; `--all-files` scans them too.

Example output (`sudoerslint examples/bad_sudoers`):

```
examples/bad_sudoers:4: HIGH SUDO006 !env_reset keeps the caller's environment
examples/bad_sudoers:5: HIGH SUDO006 env_keep preserves LD_LIBRARY_PATH, LD_PRELOAD; this allows loading attacker controlled libraries
examples/bad_sudoers:6: HIGH SUDO005 !authenticate disables password prompts (scope: Defaults:deploy)
examples/bad_sudoers:9: HIGH SUDO004 'vim' in Cmnd_Alias EDITORS can start a shell or run arbitrary code (see GTFOBins); use sudoedit or a fixed wrapper script
examples/bad_sudoers:9: HIGH SUDO004 'less' in Cmnd_Alias EDITORS can start a shell or run arbitrary code (see GTFOBins); use sudoedit or a fixed wrapper script
examples/bad_sudoers:15: HIGH SUDO001 deploy may run ALL commands as (root) without a password (NOPASSWD)
examples/bad_sudoers:16: HIGH SUDO004 'tar' can start a shell or run arbitrary code (see GTFOBins); use sudoedit or a fixed wrapper script
examples/bad_sudoers:18: HIGH SUDO004 'find' can start a shell or run arbitrary code (see GTFOBins); use sudoedit or a fixed wrapper script
examples/bad_sudoers:18: HIGH SUDO004 'python3' can start a shell or run arbitrary code (see GTFOBins); use sudoedit or a fixed wrapper script
examples/bad_sudoers:14: MEDIUM SUDO002 OPS has full root privileges: (ALL) ALL
examples/bad_sudoers:16: MEDIUM SUDO003 wildcard in command '/bin/cat /var/log/*'; it may match more paths or arguments than intended
examples/bad_sudoers:-: LOW SUDO007 Defaults use_pty is not set (default only since sudo 1.9.14)
examples/bad_sudoers:12: INFO SUDO002 root has full root privileges: (ALL:ALL) ALL
examples/bad_sudoers:13: INFO SUDO002 %sudo has full root privileges: (ALL:ALL) ALL
examples/bad_sudoers:20: INFO SUDO008 @includedir /etc/sudoers.d is not followed; scan it separately
examples/bad_sudoers: 15 finding(s)
```

Exit codes: `0` no finding at or above `--fail-on` (default `medium`),
`1` findings found, `2` a file or directory could not be read.

## Checks

| Rule | Severity | Condition |
|------|----------|-----------|
| SUDO001 | high | `NOPASSWD:` with `ALL` commands as root (medium if the Runas user is not root/ALL) |
| SUDO002 | medium | `(ALL) ALL` full root privileges for a user or group; info for `root`, `%sudo`, `%wheel`, `%admin`; high for the user list `ALL` |
| SUDO003 | medium | `*` wildcard in a command path or arguments, or a directory (`/usr/sbin/`) as command |
| SUDO004 | high | command that can start a shell or run code: shells, `su`, `vi`/`vim`/`nvim`/`view`/`ed`/`emacs`/`nano`, `less`/`more`/`man`, `python*`/`perl*`/`ruby*`/`lua*`/`php*`/`node`, `awk` variants, `find`, `env`, `xargs`, `tar`, `zip`, `git`, `busybox` |
| SUDO005 | high | `Defaults !authenticate` (global or scoped) |
| SUDO006 | high | `Defaults !env_reset`, `Defaults setenv`, the `SETENV:` tag on a command, or `env_keep` (`=` / `+=`) containing `LD_PRELOAD`, `LD_LIBRARY_PATH` or a matching wildcard such as `LD_*` |
| SUDO007 | low | `Defaults !use_pty`, or a file with global `Defaults` lines that never sets `use_pty` |
| SUDO008 | info | `#include`, `#includedir`, `@include`, `@includedir` (not followed) |
| SUDO900 | info | line that could not be parsed |

SUDO004 uses a short list based on [GTFOBins](https://gtfobins.github.io/).
Many other programs (for example `systemctl`, `journalctl`, `cp`, `tee`) can
also be abused when allowed through sudo; the list is kept short on purpose
to limit noise. Prefer `sudoedit` for editing files and small fixed wrapper
scripts for everything else. The `NOEXEC` tag does not lower the severity:
it cannot stop file reads or writes done by the program itself.

How the file is read:

- Comments (`#`) and blank lines are skipped. `#` followed by a digit
  (`#1000`) is a numeric uid, not a comment.
- Lines ending with `\` are joined with the next line; findings use the
  first line number.
- `Defaults`, `Defaults:user`, `Defaults@host`, `Defaults!cmnd` and
  `Defaults>runas` are parsed; scoped settings are reported with their scope.
- `User_Alias`, `Runas_Alias`, `Host_Alias` and `Cmnd_Alias` (`Cmd_Alias`)
  are parsed. User, Runas and Cmnd aliases defined in the same file are
  expanded when checking `ALL`. Commands inside a `Cmnd_Alias` are checked
  for SUDO003/SUDO004 at the alias definition line.
- Runas lists and tags (`NOPASSWD:`, `PASSWD:`, ...) carry over to the
  following commands on the same line, as in sudo. Options such as `CWD=`,
  `TIMEOUT=` and `sha256:` digests are skipped. Negated commands (`!cmd`) are
  not reported.
- If any scanned file sets `Defaults use_pty` globally, the missing-use_pty
  finding is not reported for the other files of the same run. So scan
  `/etc/sudoers` together with `/etc/sudoers.d`.
- Files are read as UTF-8; a leading byte order mark (BOM) is ignored.

## Limitations

- Aliases defined in another file are not known. An unknown Runas alias is
  treated as possibly root; an unknown Cmnd alias is not checked.
- Last-wins ordering of `Defaults` across files is not modelled.
- `use_pty` is on by default since sudo 1.9.14; on such systems SUDO007
  "not set" is only a reminder.
- `ALL` combined with negated commands (`ALL, !/bin/su`) is reported as full
  privileges, because such negations are easy to bypass.
- The command list for SUDO004 is not complete and matches by program name
  only.
- This is a review aid, not a guarantee that a system is secure.

## Tests

Standard library `unittest` only; nothing to install. From the project folder:

```sh
python -m unittest discover -s tests -v
```

## License

Apache-2.0, see [LICENSE](LICENSE).

Previously released under MIT; since 2026-12-17 licensed under Apache-2.0.
