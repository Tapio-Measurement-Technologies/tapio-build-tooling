from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tapio_build_tools.cli import main
from tests.archive_support import ACTIONS, write_archive_project
from tests.downloads_support import write_project


class CliTests(unittest.TestCase):
    def test_invalid_config_returns_failure_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "build-tooling.toml").write_text("schema-version = 99\n", encoding="utf-8")
            stderr = StringIO()
            with redirect_stderr(stderr):
                result = main(["--project", str(root), "config", "validate"])
            self.assertEqual(result, 2)
            self.assertIn("unsupported schema-version", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    @patch("tapio_build_tools.cli.audit_node")
    def test_dispatches_node_audit(self, audit_node) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "package.json").write_text("{}\n", encoding="utf-8")
            (root / "package-lock.json").write_text("{}\n", encoding="utf-8")
            (root / "build-tooling.toml").write_text(
                """schema-version = 1
[organization]
name = "Tapio"
[products.demo]
name = "Demo"
[ecosystems.node]
version = "24"
package = "package.json"
lock = "package-lock.json"
""",
                encoding="utf-8",
            )
            self.assertEqual(main(["--project", str(root), "node", "audit"]), 0)
            audit_node.assert_called_once()


    @patch("tapio_build_tools.cli.compile_requirements")
    def test_no_cooldown_waives_the_configured_cooldown(self, compile_requirements) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            compile_requirements.return_value = []
            with redirect_stdout(StringIO()):
                result = main([
                    "--project", str(root), "python", "requirements", "compile", "--no-cooldown",
                ])
            self.assertEqual(result, 0)
            self.assertFalse(compile_requirements.call_args.kwargs["cooldown"])

    @patch("tapio_build_tools.cli.check_python_cooldown")
    def test_cooldown_is_skipped_when_none_is_configured(self, check) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            stdout = StringIO()
            with redirect_stdout(stdout):
                result = main([
                    "--project", str(root), "python", "cooldown", "--group", "runtime",
                ])
            self.assertEqual(result, 0)
            check.assert_not_called()
            self.assertIn("no cooldown configured", stdout.getvalue())

    @patch("tapio_build_tools.cli.check_python_cooldown")
    def test_days_overrides_the_configured_cooldown(self, check) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            check.return_value = []
            before = datetime.now(timezone.utc)
            with redirect_stdout(StringIO()):
                result = main([
                    "--project", str(root), "python", "cooldown", "--group", "runtime", "--days", "30",
                ])
            self.assertEqual(result, 0)
            moment = check.call_args.args[2]
            self.assertLess(moment, before - timedelta(days=30) + timedelta(minutes=5))
            self.assertGreater(moment, before - timedelta(days=30, minutes=5))

    @patch("tapio_build_tools.cli.check_python_cooldown")
    def test_a_passing_cooldown_check_counts_the_releases_it_excepted(self, check) -> None:
        from tapio_build_tools.cooldown import Pinned

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            now = datetime.now(timezone.utc)
            check.return_value = [Pinned("certifi==2026.10.19", now, "certifi", "2026.10.19"),
                                  Pinned("idna==3.10", now - timedelta(days=90), "idna", "3.10")]
            stdout = StringIO()
            with redirect_stdout(stdout):
                result = main([
                    "--project", str(root), "python", "cooldown", "--group", "runtime", "--days", "7",
                ])
            self.assertEqual(result, 0)
            self.assertRegex(stdout.getvalue(), r"runtime: 2 release\(s\), none newer than \S+ other than 1 excepted")

    def test_a_cooldown_outside_the_supported_range_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            stderr = StringIO()
            with redirect_stderr(stderr), self.assertRaises(SystemExit):
                main([
                    "--project", str(root), "python", "cooldown", "--group", "runtime", "--days", "0",
                ])
            self.assertIn("from 1 to 365", stderr.getvalue())

    @patch("tapio_build_tools.cli.generate_sbom")
    def test_dispatches_pyapp_sbom_options(self, generate_sbom) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            generate_sbom.return_value = root / "out.json"
            with redirect_stdout(StringIO()):
                result = main([
                    "--project", str(root), "python", "sbom", "--group", "runtime",
                    "--output", "out.json", "--artifact", "demo.exe", "--artifact-kind", "pyapp",
                    "--pyapp-version", "0.31.0", "--python-standalone-release", "20261201",
                    "--python-standalone-version", "3.12.16", "--pyapp-patch", "tapio.patch",
                ])
            self.assertEqual(result, 0)
            options = generate_sbom.call_args.kwargs
            self.assertEqual(options["artifact_kind"], "pyapp")
            self.assertEqual(options["pyapp_version"], "0.31.0")
            self.assertEqual(options["python_standalone_release"], "20261201")
            self.assertEqual(options["python_standalone_version"], "3.12.16")
            self.assertEqual(options["pyapp_patch"], "tapio.patch")
            self.assertIsNone(options["pyinstaller_version"])

    @patch("tapio_build_tools.cli.publish_downloads")
    def test_dispatches_downloads_publish(self, publish_downloads) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            publish_downloads.return_value = SimpleNamespace(version="v1.2.0", programs={})
            with redirect_stdout(StringIO()):
                result = main([
                    "--project", str(root), "downloads", "publish", "--version", "v1.2.0",
                    "--bucket", "bucket", "--base-url", "https://example.invalid",
                    "--output-dir", str(root / "site"), "--program", "demo", "--dry-run", "--aws-region", "eu-north-1",
                ])
            self.assertEqual(result, 0)
            options = publish_downloads.call_args.kwargs
            self.assertEqual(options["version"], "v1.2.0")
            self.assertEqual(options["programs"], ["demo"])
            self.assertTrue(options["dry_run"])
            self.assertEqual(options["aws_region"], "eu-north-1")

    @patch("tapio_build_tools.cli.publish_notes")
    def test_dispatches_downloads_notes(self, publish_notes) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            (root / "notes.md").write_text("## Fixed\n", encoding="utf-8")
            publish_notes.return_value = {"demo": True}
            with redirect_stdout(StringIO()) as out:
                result = main([
                    "--project", str(root), "downloads", "notes", "--version", "v1.2.0",
                    "--notes-file", str(root / "notes.md"), "--bucket", "bucket", "--output-dir", str(root / "n"),
                ])
            self.assertEqual(result, 0)
            self.assertEqual(publish_notes.call_args.kwargs["notes"], "## Fixed\n")
            self.assertIn("demo v1.2.0: notes updated", out.getvalue())

    def test_a_prerelease_fails_without_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_project(root)
            stderr = StringIO()
            with redirect_stderr(stderr):
                result = main([
                    "--project", str(root), "downloads", "publish", "--version", "v1.2.0-beta.1",
                    "--bucket", "bucket", "--base-url", "https://example.invalid", "--dry-run",
                    "--existing-manifest", "/dev/null", "--output-dir", str(root / "site"),
                ])
            self.assertEqual(result, 2)
            self.assertIn("is a pre-release; not published", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

    def test_archive_names_are_printed_for_github_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_archive_project(root)
            with patch.dict("os.environ", ACTIONS, clear=False), redirect_stdout(StringIO()) as out:
                result = main(["--project", str(root), "archive", "names", "--release-tag", "v1.3.0"])
            self.assertEqual(result, 0)
            self.assertIn("archive-id=v1.3.0\nrelease-tag=v1.3.0\n", out.getvalue())

    @patch("tapio_build_tools.cli.publish_archive")
    def test_dispatches_archive_publish(self, publish_archive) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_archive_project(root)
            publish_archive.return_value = SimpleNamespace(prefix="gadget/v1.2.0", files=[1, 2, 3])
            with redirect_stdout(StringIO()) as out:
                result = main([
                    "--project", str(root), "archive", "publish", "--release-tag", "v1.2.0",
                    "--builder-image", "gadget-builder:local", "--bucket", "bucket", "--retention-days", "365",
                    "--output-dir", str(root / "out"), "--dry-run", "--aws-region", "eu-north-1",
                ])
            self.assertEqual(result, 0)
            options = publish_archive.call_args.kwargs
            self.assertEqual(options["release_tag"], "v1.2.0")
            self.assertEqual(options["builder_image"], "gadget-builder:local")
            self.assertEqual(options["retention_days"], 365)
            self.assertTrue(options["dry_run"])
            self.assertIn("Would upload gadget/v1.2.0: 3 file(s)", out.getvalue())

    def test_an_archive_that_cannot_be_named_fails_without_a_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_archive_project(root)
            stderr = StringIO()
            with patch.dict("os.environ", {}, clear=True), redirect_stderr(stderr):
                result = main(["--project", str(root), "archive", "publish", "--commit", "abc"])
            self.assertEqual(result, 2)
            self.assertIn("--release-tag is required outside GitHub Actions", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
