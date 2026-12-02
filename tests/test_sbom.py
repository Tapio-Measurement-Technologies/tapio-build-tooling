from pathlib import Path
import json
import platform
import tempfile
import unittest
from unittest.mock import patch

from tapio_build_tools.config import load_config
from tapio_build_tools.ecosystems.python.sbom import (
    SbomError,
    connect_root_dependencies,
    generate_sbom,
    sha256_file,
)


class SbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        (self.root / "requirements.in").write_text("Example_Package==1\n", encoding="utf-8")
        (self.root / "requirements.txt").write_text("example-package==1\n", encoding="utf-8")
        (self.root / "build-tooling.toml").write_text(
            """schema-version = 1
[organization]
name = "Tapio"
website = "https://example.com"
[products.demo]
name = "Demo"
license-id = "GPL-3.0-or-later"
repository = "https://example.com/demo"
[ecosystems.python]
version = "3.12"
[[ecosystems.python.requirements]]
name = "runtime"
input = "requirements.in"
lock = "requirements.txt"
""",
            encoding="utf-8",
        )
        self.config = load_config(self.root)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def fake_cyclonedx(lock, output, spec_version, project) -> None:
        output.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": spec_version,
                    "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000",
                    "version": 1,
                    "metadata": {},
                    "components": [
                        {
                            "type": "library",
                            "bom-ref": "pkg:pypi/example-package@1",
                            "name": "example-package",
                            "version": "1",
                            "purl": "pkg:pypi/example-package@1",
                        }
                    ],
                    "dependencies": [{"ref": "pkg:pypi/example-package@1"}],
                }
            ),
            encoding="utf-8",
        )

    @patch("tapio_build_tools.ecosystems.python.sbom.validate_json")
    @patch("tapio_build_tools.ecosystems.python.sbom._run_cyclonedx")
    def test_generates_source_sbom_without_artifact_metadata(self, run, validate) -> None:
        run.side_effect = self.fake_cyclonedx
        output = generate_sbom(
            self.config,
            group_name="runtime",
            product_id="demo",
            output="demo.cdx.json",
            version="1.2.3",
            commit_sha="abc",
            build_platform="linux",
        )
        bom = json.loads(output.read_text())
        root = bom["metadata"]["component"]
        self.assertEqual(root["name"], "Demo")
        self.assertNotIn("hashes", root)
        self.assertEqual(bom["dependencies"][-1]["dependsOn"], ["pkg:pypi/example-package@1"])
        validate.assert_called_once()

    @patch("tapio_build_tools.ecosystems.python.sbom.validate_json")
    @patch("tapio_build_tools.ecosystems.python.sbom._run_cyclonedx")
    def test_artifact_sbom_hashes_file_and_adds_embedded_parts(self, run, validate) -> None:
        run.side_effect = self.fake_cyclonedx
        artifact = self.root / "demo.exe"
        artifact.write_bytes(b"artifact")
        output = generate_sbom(
            self.config,
            group_name="runtime",
            product_id="demo",
            output="artifact.cdx.json",
            version="1.2.3",
            artifact=artifact,
            artifact_kind="pyinstaller",
            pyinstaller_version="6.19.0",
        )
        bom = json.loads(output.read_text())
        self.assertEqual(bom["metadata"]["component"]["hashes"][0]["content"], sha256_file(artifact))
        names = {component["name"] for component in bom["components"]}
        self.assertIn("Python", names)
        self.assertIn("PyInstaller bootloader", names)

    def generate_artifact(self, **options) -> dict:
        artifact = self.root / "demo.exe"
        artifact.write_bytes(b"artifact")
        with patch(
            "tapio_build_tools.ecosystems.python.sbom._run_cyclonedx",
            side_effect=self.fake_cyclonedx,
        ):
            output = generate_sbom(
                self.config,
                group_name="runtime",
                product_id="demo",
                output="artifact.cdx.json",
                version="1.2.3",
                commit_sha="abc",
                build_platform="windows",
                build_timestamp="2026-12-01T00:00:00Z",
                artifact=artifact,
                **options,
            )
        return json.loads(output.read_text())

    PYAPP = {
        "artifact_kind": "pyapp",
        "pyapp_version": "0.31.0",
        "python_standalone_release": "20261201",
        "python_standalone_version": "3.12.16",
    }

    def test_pyinstaller_artifact_sbom_is_unchanged(self) -> None:
        bom = self.generate_artifact(artifact_kind="pyinstaller", pyinstaller_version="6.19.0")
        python = f"pkg:generic/python@{platform.python_version()}"
        bootloader = "pkg:generic/pyinstaller-bootloader@6.19.0"
        self.assertEqual(
            bom["components"][1:],
            [
                {
                    "type": "framework",
                    "bom-ref": python,
                    "name": "Python",
                    "version": platform.python_version(),
                    "purl": python,
                    "properties": [{"name": "tapio:sbom:embedded-part", "value": "interpreter"}],
                },
                {
                    "type": "framework",
                    "bom-ref": bootloader,
                    "name": "PyInstaller bootloader",
                    "version": "6.19.0",
                    "purl": bootloader,
                    "externalReferences": [
                        {"type": "vcs", "url": "https://github.com/pyinstaller/pyinstaller"}
                    ],
                    "properties": [{"name": "tapio:sbom:embedded-part", "value": "bootloader"}],
                },
            ],
        )
        root = bom["metadata"]["component"]["bom-ref"]
        self.assertEqual(
            bom["dependencies"],
            [
                {"ref": "pkg:pypi/example-package@1"},
                {"ref": python},
                {"ref": bootloader},
                {"ref": root, "dependsOn": sorted([bootloader, "pkg:pypi/example-package@1", python])},
            ],
        )
        self.assertEqual(
            [item["name"] for item in bom["metadata"]["properties"]],
            [
                "tapio:sbom:commit-sha",
                "tapio:sbom:platform",
                "tapio:sbom:requirements-file",
                "tapio:sbom:generator",
                "tapio:sbom:artifact-name",
                "tapio:sbom:artifact-size",
            ],
        )

    def test_pyapp_artifact_sbom_records_runtime_and_launcher(self) -> None:
        patch_file = self.root / "scripts/pyapp/pyapp-0.31.0-tapio.patch"
        patch_file.parent.mkdir(parents=True)
        patch_file.write_bytes(b"--- a\n+++ b\n")
        bom = self.generate_artifact(**self.PYAPP, pyapp_patch="scripts/pyapp/pyapp-0.31.0-tapio.patch")
        by_ref = {component["bom-ref"]: component for component in bom["components"]}
        self.assertEqual(
            sorted(by_ref),
            ["pkg:cargo/pyapp@0.31.0", "pkg:generic/python@3.12.16", "pkg:pypi/example-package@1"],
        )
        python = by_ref["pkg:generic/python@3.12.16"]
        self.assertEqual(python["version"], "3.12.16")
        self.assertEqual(
            python["description"], "CPython 3.12.16 built by python-build-standalone 20261201"
        )
        self.assertEqual(
            python["externalReferences"][0]["url"],
            "https://github.com/astral-sh/python-build-standalone",
        )
        self.assertIn(
            {"name": "tapio:sbom:python-build-standalone-release", "value": "20261201"},
            python["properties"],
        )
        self.assertIn({"name": "tapio:sbom:embedded-part", "value": "interpreter"}, python["properties"])
        launcher = by_ref["pkg:cargo/pyapp@0.31.0"]
        self.assertEqual(launcher["name"], "PyApp")
        self.assertEqual(launcher["licenses"], [{"expression": "Apache-2.0 OR MIT"}])
        self.assertEqual(launcher["externalReferences"], [{"type": "vcs", "url": "https://github.com/ofek/pyapp"}])
        self.assertEqual(launcher["pedigree"], {"patches": [{"type": "unofficial"}]})
        properties = {item["name"]: item["value"] for item in launcher["properties"]}
        self.assertEqual(
            properties,
            {
                "tapio:sbom:embedded-part": "launcher",
                "tapio:sbom:patched": "true",
                "tapio:sbom:patch-file": "scripts/pyapp/pyapp-0.31.0-tapio.patch",
                "tapio:sbom:patch-sha256": sha256_file(patch_file),
            },
        )
        root = bom["metadata"]["component"]["bom-ref"]
        [graph] = [item for item in bom["dependencies"] if item["ref"] == root]
        self.assertEqual(
            graph["dependsOn"],
            ["pkg:cargo/pyapp@0.31.0", "pkg:generic/python@3.12.16", "pkg:pypi/example-package@1"],
        )
        names = {component["name"] for component in bom["components"]}
        self.assertNotIn("PyInstaller bootloader", names)

    def test_pyapp_without_patch_claims_no_patch(self) -> None:
        bom = self.generate_artifact(**self.PYAPP)
        [launcher] = [c for c in bom["components"] if c["name"] == "PyApp"]
        self.assertNotIn("pedigree", launcher)
        self.assertEqual(
            launcher["properties"], [{"name": "tapio:sbom:embedded-part", "value": "launcher"}]
        )

    def test_pyapp_requires_its_runtime_options(self) -> None:
        for missing in self.PYAPP:
            if missing == "artifact_kind":
                continue
            option = "--" + missing.replace("_", "-")
            with self.subTest(missing=option):
                options = {k: v for k, v in self.PYAPP.items() if k != missing}
                with self.assertRaisesRegex(SbomError, f"requires {option}"):
                    self.generate_artifact(**options)

    def test_pyapp_rejects_malformed_versions(self) -> None:
        for field, value in [
            ("pyapp_version", "latest"),
            ("python_standalone_release", "2026-12-01"),
            ("python_standalone_version", "3.12"),
        ]:
            with self.subTest(field=field):
                with self.assertRaises(SbomError):
                    self.generate_artifact(**{**self.PYAPP, field: value})

    def test_pyapp_rejects_missing_patch(self) -> None:
        with self.assertRaisesRegex(SbomError, "patch does not exist"):
            self.generate_artifact(**self.PYAPP, pyapp_patch="missing.patch")

    def test_kind_options_do_not_cross(self) -> None:
        with self.assertRaisesRegex(SbomError, "--pyapp-version apply only to --artifact-kind pyapp"):
            self.generate_artifact(
                artifact_kind="pyinstaller", pyinstaller_version="6.19.0", pyapp_version="0.31.0"
            )
        with self.assertRaisesRegex(SbomError, "--pyinstaller-version applies only"):
            self.generate_artifact(**self.PYAPP, pyinstaller_version="6.19.0")

    def test_lock_only_graph_treats_all_components_as_roots(self) -> None:
        bom = {
            "components": [
                {"bom-ref": "a", "name": "a"},
                {"bom-ref": "b", "name": "b"},
            ]
        }
        connect_root_dependencies(bom, "root", None)
        self.assertEqual(bom["dependencies"][0]["dependsOn"], ["a", "b"])

    def test_requires_artifact_kind_with_artifact(self) -> None:
        artifact = self.root / "demo.exe"
        artifact.write_bytes(b"artifact")
        with self.assertRaisesRegex(SbomError, "must be supplied together"):
            generate_sbom(
                self.config,
                group_name="runtime",
                product_id="demo",
                output="bad.cdx.json",
                version="1",
                artifact=artifact,
            )


if __name__ == "__main__":
    unittest.main()

