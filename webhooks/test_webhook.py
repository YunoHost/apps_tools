import datetime
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tomlkit
from git import Repo

sys.path.insert(0, str(Path(__file__).resolve().parent))

from webhook import (  # noqa: E402
    append_security_advisory,
    append_pre_upgrade_message,
    parse_security_command,
    update_pr_branch,
)


class SecurityCommandTest(unittest.TestCase):
    def test_parse_security_command_uses_default_level(self):
        command = parse_security_command(
            "!security CVE-2026-1234 / Remote code execution "
            "https://example.org/advisory https://example.org/cve"
        )

        self.assertEqual(
            command,
            {
                "date": datetime.date.today().isoformat(),
                "level": "danger",
                "title": "CVE-2026-1234 / Remote code execution",
                "more_infos": [
                    "https://example.org/advisory",
                    "https://example.org/cve",
                ],
            },
        )

    def test_parse_security_command_accepts_warning_level_and_quoted_title(self):
        command = parse_security_command(
            '!security warning "CVE-2026-1234 / Information disclosure" '
            "https://example.org/advisory"
        )

        self.assertEqual(command["level"], "warning")
        self.assertEqual(
            command["title"], "CVE-2026-1234 / Information disclosure"
        )

    def test_parse_security_command_accepts_explicit_date(self):
        command = parse_security_command(
            "!security --date=2026-12-04 CVE-2026-1234 / Remote code execution "
            "https://example.org/advisory"
        )

        self.assertEqual(command["date"], "2026-12-04")

    def test_parse_security_command_rejects_invalid_input(self):
        commands = [
            "!security missing-reference",
            '!security "Missing URLs"',
            '!security "Invalid URL" example.org/advisory',
            "!security https://example.org/advisory",
            "!security Description https://example.org/advisory trailing",
            "!security --date 2026-02-30 Description https://example.org/advisory",
            "!security --date 2026-12 Description https://example.org/advisory",
        ]
        for command in commands:
            with self.subTest(command=command), self.assertRaises(ValueError):
                parse_security_command(command)

    def test_append_security_notice_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "doc/PRE_UPGRADE.d/1.2~ynh1.md"

            self.assertTrue(append_pre_upgrade_message(path, "Security notice\n"))
            self.assertFalse(append_pre_upgrade_message(path, "Security notice\n"))
            self.assertEqual(path.read_text(), "Security notice\n")

    def test_pre_upgrade_updates_retry_without_stomping_each_other(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            remote = Repo.init(root / "remote", bare=True)
            seed = Repo.init(root / "seed")
            notice_path = Path("doc/PRE_UPGRADE.d/1.2~ynh1.md")
            (root / "seed/doc/PRE_UPGRADE.d").mkdir(parents=True)
            (root / "seed" / notice_path).write_text("")
            seed.index.add([str(notice_path)])
            seed.index.commit("Initialize app")
            seed.create_remote("origin", str(root / "remote"))
            seed.git.push("--set-upstream", "origin", "master")

            concurrent = Repo.clone_from(str(root / "remote"), root / "concurrent")
            security = Repo.clone_from(str(root / "remote"), root / "security")
            injected = False

            def update_security(worktree):
                nonlocal injected
                path = worktree / notice_path
                append_pre_upgrade_message(path, "Security notice\n")

                if not injected:
                    concurrent_file = (
                        Path(concurrent.working_tree_dir) / notice_path
                    )
                    concurrent_file.write_text("Changelog notice\n")
                    concurrent.git.add(str(notice_path))
                    concurrent.index.commit("Add changelog")
                    concurrent.remote().push()
                    injected = True

                return notice_path, "Add security notice"

            update_pr_branch(
                security,
                "example/example_ynh",
                "master",
                update_security,
                remote_url=str(root / "remote"),
            )

            result = Repo.clone_from(str(root / "remote"), root / "result")
            contents = (Path(result.working_tree_dir) / notice_path).read_text()
            self.assertIn("Changelog notice\n", contents)
            self.assertIn("Security notice\n", contents)

    def test_append_security_advisory_preserves_existing_entries(self):
        class FixedDate(datetime.date):
            @classmethod
            def today(cls):
                return cls(2026, 12, 29)

        security = tomlkit.loads(
            """
[apps]

    [[apps.example]]
    date = "2026-01-01"
    title = "Example / Existing"
    more_infos = ["https://example.org/existing"]
    fixed_in_version = "1.0~ynh1"
    level = "danger"
"""
        )

        with patch("webhook.datetime.date", FixedDate):
            append_security_advisory(
                security,
                "example",
                "Example",
                "CVE-2026-1234 / Remote code execution",
                ["https://example.org/new"],
                "1.1~ynh1",
                "warning",
                "2026-12-29",
            )

        entries = security["apps"]["example"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[1]["date"], "2026-12-29")
        self.assertEqual(
            entries[1]["title"],
            "Example / CVE-2026-1234 / Remote code execution",
        )
        self.assertEqual(entries[1]["more_infos"], ["https://example.org/new"])
        self.assertEqual(entries[1]["fixed_in_version"], "1.1~ynh1")
        self.assertEqual(entries[1]["level"], "warning")


if __name__ == "__main__":
    unittest.main()
