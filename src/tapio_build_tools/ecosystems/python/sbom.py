"""CycloneDX evidence generation for Python products."""

from __future__ import annotations

from dataclasses import dataclass
import importlib.metadata
import json
import os
from pathlib import Path
import platform as platform_module
import re
import subprocess
import sys
import tempfile

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from tapio_build_tools.config import Config, Product
from tapio_build_tools.ecosystems.python.pins import LockError, Pin, read_pins
from tapio_build_tools.cyclonedx import validate_json
from tapio_build_tools.evidence import (
    git_commit,
    product_component,
    sha256_file,
    target_platform,
    upsert_property,
    utc_now,
)


class SbomError(RuntimeError):
    """SBOM generation failed."""


def normalized_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def direct_requirement_names(path: Path) -> set[str]:
    names: set[str] = set()
    logical_line = ""
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.split("#", 1)[0].strip()
        if not stripped or (stripped.startswith("-") and not logical_line):
            continue
        logical_line += stripped.removesuffix("\\").strip()
        if stripped.endswith("\\"):
            continue
        try:
            names.add(normalized_name(Requirement(logical_line).name))
        except ValueError as exc:
            raise SbomError(f"cannot parse direct requirement: {raw_line}") from exc
        logical_line = ""
    if logical_line:
        raise SbomError(f"unterminated requirement continuation in {path}")
    return names


def _pyinstaller_version(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        return importlib.metadata.version("pyinstaller")
    except importlib.metadata.PackageNotFoundError as exc:
        raise SbomError(
            "PyInstaller must be installed or --pyinstaller-version supplied for artifact evidence"
        ) from exc


def add_pyinstaller_components(bom: dict, version: str) -> tuple[str, str]:
    python_version = platform_module.python_version()
    python_ref = f"pkg:generic/python@{python_version}"
    bootloader_ref = f"pkg:generic/pyinstaller-bootloader@{version}"
    bom.setdefault("components", []).extend(
        [
            {
                "type": "framework",
                "bom-ref": python_ref,
                "name": "Python",
                "version": python_version,
                "purl": python_ref,
                "properties": [{"name": "tapio:sbom:embedded-part", "value": "interpreter"}],
            },
            {
                "type": "framework",
                "bom-ref": bootloader_ref,
                "name": "PyInstaller bootloader",
                "version": version,
                "purl": bootloader_ref,
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/pyinstaller/pyinstaller"}
                ],
                "properties": [{"name": "tapio:sbom:embedded-part", "value": "bootloader"}],
            },
        ]
    )
    dependencies = bom.setdefault("dependencies", [])
    existing = {item.get("ref") for item in dependencies}
    for reference in (python_ref, bootloader_ref):
        if reference not in existing:
            dependencies.append({"ref": reference})
    return python_ref, bootloader_ref


PYTHON_BUILD_STANDALONE = "https://github.com/astral-sh/python-build-standalone"
PYAPP = "https://github.com/ofek/pyapp"
PYAPP_LICENSE = "Apache-2.0 OR MIT"


@dataclass(frozen=True)
class PyAppRuntime:
    """What a PyApp executable carries besides the locked packages.

    PyApp embeds a python-build-standalone CPython distribution and installs
    the locked packages into it on first run; the launcher itself is PyApp's
    Rust binary, built from its release source with an optional local patch.
    """

    pyapp_version: str
    standalone_release: str
    python_version: str
    patch_name: str | None = None
    patch_sha256: str | None = None


def pyapp_runtime(
    project: Path,
    *,
    pyapp_version: str | None,
    standalone_release: str | None,
    python_version: str | None,
    patch: str | Path | None,
) -> PyAppRuntime:
    missing = [
        option
        for option, value in (
            ("--pyapp-version", pyapp_version),
            ("--python-standalone-release", standalone_release),
            ("--python-standalone-version", python_version),
        )
        if not value
    ]
    if missing:
        raise SbomError("artifact kind pyapp requires " + ", ".join(missing))
    assert pyapp_version and standalone_release and python_version
    if not re.fullmatch(r"\d+\.\d+\.\d+", pyapp_version):
        raise SbomError(f"PyApp version is not MAJOR.MINOR.PATCH: {pyapp_version}")
    if not re.fullmatch(r"\d{8}", standalone_release):
        raise SbomError(
            f"python-build-standalone release is not a YYYYMMDD tag: {standalone_release}"
        )
    if not re.fullmatch(r"\d+\.\d+\.\d+", python_version):
        raise SbomError(f"CPython version is not MAJOR.MINOR.PATCH: {python_version}")
    if patch is None:
        return PyAppRuntime(pyapp_version, standalone_release, python_version)
    patch_path = Path(patch)
    if not patch_path.is_absolute():
        patch_path = project / patch_path
    patch_path = patch_path.resolve()
    if not patch_path.is_file():
        raise SbomError(f"PyApp patch does not exist: {patch_path}")
    try:
        patch_name = patch_path.relative_to(project.resolve()).as_posix()
    except ValueError:
        patch_name = patch_path.name
    return PyAppRuntime(
        pyapp_version,
        standalone_release,
        python_version,
        patch_name=patch_name,
        patch_sha256=sha256_file(patch_path),
    )


def add_pyapp_components(bom: dict, runtime: PyAppRuntime) -> tuple[str, str]:
    python_ref = f"pkg:generic/python@{runtime.python_version}"
    launcher_ref = f"pkg:cargo/pyapp@{runtime.pyapp_version}"
    launcher_properties = [{"name": "tapio:sbom:embedded-part", "value": "launcher"}]
    launcher: dict = {
        "type": "application",
        "bom-ref": launcher_ref,
        "name": "PyApp",
        "version": runtime.pyapp_version,
        "purl": launcher_ref,
        "licenses": [{"expression": PYAPP_LICENSE}],
        "externalReferences": [{"type": "vcs", "url": PYAPP}],
        "properties": launcher_properties,
    }
    if runtime.patch_name is not None:
        launcher["pedigree"] = {"patches": [{"type": "unofficial"}]}
        launcher_properties.extend(
            [
                {"name": "tapio:sbom:patched", "value": "true"},
                {"name": "tapio:sbom:patch-file", "value": runtime.patch_name},
                {"name": "tapio:sbom:patch-sha256", "value": runtime.patch_sha256 or ""},
            ]
        )
    bom.setdefault("components", []).extend(
        [
            {
                "type": "framework",
                "bom-ref": python_ref,
                "name": "Python",
                "version": runtime.python_version,
                "purl": python_ref,
                "description": (
                    f"CPython {runtime.python_version} built by python-build-standalone "
                    f"{runtime.standalone_release}"
                ),
                "externalReferences": [
                    {
                        "type": "vcs",
                        "url": PYTHON_BUILD_STANDALONE,
                        "comment": f"release {runtime.standalone_release}",
                    }
                ],
                "properties": [
                    {"name": "tapio:sbom:embedded-part", "value": "interpreter"},
                    {
                        "name": "tapio:sbom:python-build-standalone-release",
                        "value": runtime.standalone_release,
                    },
                ],
            },
            launcher,
        ]
    )
    dependencies = bom.setdefault("dependencies", [])
    existing = {item.get("ref") for item in dependencies}
    for reference in (python_ref, launcher_ref):
        if reference not in existing:
            dependencies.append({"ref": reference})
    return python_ref, launcher_ref


def connect_root_dependencies(
    bom: dict,
    root_ref: str,
    direct_names: set[str] | None,
    additional_refs: tuple[str, ...] = (),
) -> None:
    components = bom.get("components", [])
    if direct_names is None:
        direct_refs = [component["bom-ref"] for component in components]
    else:
        direct_refs = [
            component["bom-ref"]
            for component in components
            if normalized_name(component.get("name", "")) in direct_names
        ]
        found = {
            normalized_name(component.get("name", ""))
            for component in components
            if component.get("bom-ref") in direct_refs
        }
        missing = direct_names - found
        if missing:
            raise SbomError(
                "direct requirements missing from generated SBOM: " + ", ".join(sorted(missing))
            )
    dependencies = bom.setdefault("dependencies", [])
    root = next((item for item in dependencies if item.get("ref") == root_ref), None)
    if root is None:
        root = {"ref": root_ref}
        dependencies.append(root)
    root["dependsOn"] = sorted({*direct_refs, *additional_refs})


def version_url_components(bom: dict, pins: list[Pin]) -> None:
    """Give each wheel the lock pins by URL the version and hash it was pinned at.

    cyclonedx-py reads a URL requirement as a name and a download URL: the
    component has no version and its purl names none, which leaves the one
    first-party library in a product's bill of materials as the one entry it
    cannot say anything about. The lock's pin, read from the wheel's own file
    name, says which release it is, and the lock's hash which file.
    """
    by_name = {pin.name: pin for pin in pins if pin.url}
    for component in bom.get("components", []):
        purl = component.get("purl", "")
        if not purl.startswith("pkg:pypi/") or component.get("version"):
            continue
        pin = by_name.get(canonicalize_name(component.get("name", "")))
        if pin is None:
            continue
        name, _, qualifiers = purl[len("pkg:pypi/"):].partition("?")
        component["version"] = pin.version
        component["purl"] = f"pkg:pypi/{name}@{pin.version}" + (f"?{qualifiers}" if qualifiers else "")
        [digest] = pin.hashes
        component["hashes"] = [{"alg": "SHA-256", "content": digest}]


def _run_cyclonedx(lock: Path, output: Path, spec_version: str, project: Path) -> None:
    command = [
        sys.executable,
        "-m",
        "cyclonedx_py",
        "requirements",
        str(lock),
        "--spec-version",
        spec_version,
        "--output-format",
        "JSON",
        "--output-file",
        str(output),
        "--validate",
    ]
    try:
        subprocess.run(command, cwd=project, check=True)
    except subprocess.CalledProcessError as exc:
        raise SbomError("cyclonedx-py failed") from exc


def _stamp(
    bom: dict,
    *,
    config: Config,
    product: Product,
    group_name: str,
    version: str,
    commit_sha: str,
    build_platform: str,
    build_timestamp: str,
    artifact: Path | None,
    pyinstaller_version: str | None,
    pyapp: PyAppRuntime | None = None,
) -> None:
    group = config.require_python().requirement(group_name)
    metadata = bom.setdefault("metadata", {})
    metadata["timestamp"] = build_timestamp
    component = product_component(product, config.organization.name, version)
    metadata["component"] = component

    embedded: tuple[str, ...] = ()
    if artifact is not None:
        component["hashes"] = [{"alg": "SHA-256", "content": sha256_file(artifact)}]
        if pyapp is not None:
            embedded = add_pyapp_components(bom, pyapp)
        else:
            embedded = add_pyinstaller_components(
                bom, _pyinstaller_version(pyinstaller_version)
            )

    properties = metadata.setdefault("properties", [])
    upsert_property(properties, "tapio:sbom:commit-sha", commit_sha)
    upsert_property(properties, "tapio:sbom:platform", build_platform)
    upsert_property(
        properties,
        "tapio:sbom:requirements-file",
        str(group.lock.relative_to(config.project)),
    )
    upsert_property(properties, "tapio:sbom:generator", "cyclonedx-py")
    if artifact is not None:
        upsert_property(properties, "tapio:sbom:artifact-name", artifact.name)
        upsert_property(properties, "tapio:sbom:artifact-size", str(artifact.stat().st_size))

    direct_names = direct_requirement_names(group.input) if group.input else None
    connect_root_dependencies(bom, component["bom-ref"], direct_names, embedded)


def _validate_semantics(bom: dict, product: Product, *, artifact: bool) -> None:
    if bom.get("bomFormat") != "CycloneDX" or not bom.get("specVersion"):
        raise SbomError("generated file is not a versioned CycloneDX BOM")
    if not bom.get("components"):
        raise SbomError("generated CycloneDX BOM has no components")
    component = (bom.get("metadata") or {}).get("component") or {}
    if component.get("name") != product.name:
        raise SbomError("generated CycloneDX BOM has wrong root component")
    if bool(component.get("hashes")) != artifact:
        raise SbomError("artifact hash metadata does not match generation mode")
    root = next(
        (item for item in bom.get("dependencies", []) if item.get("ref") == component.get("bom-ref")),
        None,
    )
    if root is None or not root.get("dependsOn"):
        raise SbomError("generated CycloneDX BOM has no root dependency graph")
    unversioned = sorted(item.get("name", "?") for item in bom["components"] if not item.get("version"))
    if unversioned:
        raise SbomError(f"generated CycloneDX BOM has components with no version: {', '.join(unversioned)}")


def generate_sbom(
    config: Config,
    *,
    group_name: str,
    product_id: str | None,
    output: str | Path,
    version: str,
    commit_sha: str | None = None,
    build_platform: str | None = None,
    build_timestamp: str | None = None,
    spec_version: str = "1.6",
    artifact: str | Path | None = None,
    artifact_kind: str | None = None,
    pyinstaller_version: str | None = None,
    pyapp_version: str | None = None,
    python_standalone_release: str | None = None,
    python_standalone_version: str | None = None,
    pyapp_patch: str | Path | None = None,
) -> Path:
    if spec_version not in {"1.6", "1.7"}:
        raise SbomError(f"unsupported CycloneDX specification version: {spec_version}")
    if (artifact is None) != (artifact_kind is None):
        raise SbomError("--artifact and --artifact-kind must be supplied together")
    if artifact_kind not in {None, "pyinstaller", "pyapp"}:
        raise SbomError(f"unsupported artifact kind: {artifact_kind}")
    pyapp_options = {
        "--pyapp-version": pyapp_version,
        "--python-standalone-release": python_standalone_release,
        "--python-standalone-version": python_standalone_version,
        "--pyapp-patch": pyapp_patch,
    }
    if artifact_kind != "pyapp":
        stray = [option for option, value in pyapp_options.items() if value is not None]
        if stray:
            raise SbomError(", ".join(stray) + " apply only to --artifact-kind pyapp")
    elif pyinstaller_version is not None:
        raise SbomError("--pyinstaller-version applies only to --artifact-kind pyinstaller")
    pyapp = (
        pyapp_runtime(
            config.project,
            pyapp_version=pyapp_version,
            standalone_release=python_standalone_release,
            python_version=python_standalone_version,
            patch=pyapp_patch,
        )
        if artifact_kind == "pyapp"
        else None
    )

    product = config.product(product_id)
    group = config.require_python().requirement(group_name)
    artifact_path = Path(artifact).resolve() if artifact is not None else None
    if artifact_path is not None and not artifact_path.is_file():
        raise SbomError(f"artifact does not exist: {artifact_path}")
    output_path = Path(output)
    if not output_path.is_absolute():
        output_path = config.project / output_path
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.", suffix=".tmp", dir=output_path.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        _run_cyclonedx(group.lock, temporary, spec_version, config.project)
        try:
            bom = json.loads(temporary.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise SbomError("cyclonedx-py produced invalid JSON") from exc
        try:
            version_url_components(bom, read_pins(group.lock))
        except LockError as exc:
            raise SbomError(str(exc)) from exc
        _stamp(
            bom,
            config=config,
            product=product,
            group_name=group_name,
            version=version,
            commit_sha=commit_sha or git_commit(config.project),
            build_platform=build_platform or target_platform(),
            build_timestamp=build_timestamp or utc_now(),
            artifact=artifact_path,
            pyinstaller_version=pyinstaller_version,
            pyapp=pyapp,
        )
        _validate_semantics(bom, product, artifact=artifact_path is not None)
        serialized = json.dumps(bom, indent=2, sort_keys=True) + "\n"
        validate_json(serialized, bom["specVersion"])
        temporary.write_text(serialized, encoding="utf-8")
        os.replace(temporary, output_path)
    finally:
        temporary.unlink(missing_ok=True)
    return output_path
