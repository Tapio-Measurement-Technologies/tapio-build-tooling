# Compatibility Examples

Example configurations are stored outside consumer repositories for validation.
Copy chosen file to consumer root as `build-tooling.toml` before adoption.

| Repository | Dependency evidence | Release capability |
| --- | --- | --- |
| tapio-analysis | Lock-only combined dependency set | PyInstaller |
| rqp-configurator | Complete npm package lock | Source only |

The `downloads-*.toml` files are not tied to a repository. They show the two
shapes of a `downloads` table: one copyleft program publishing its source
beside the binary, and one product shipped as several programs for several
operating systems. Product and program names in them are placeholders.

| Example | Shape |
| --- | --- |
| downloads-single-program | One GPL program, Windows only, source archive and SBOM published |
| downloads-program-suite | One proprietary product, two programs, Windows and Linux |

The `archive-*.toml` files show an `archive` table: a project whose builds are
kept in a private bucket rather than offered for download, and which needs no
package ecosystem.

| Example | Shape |
| --- | --- |
| archive-firmware | One proprietary firmware image, no ecosystem, custom zip name |

The `container-*.toml` files show a `container` table: a product shipped as a
container image, whose scan honours the Python ecosystem's accepted risks for
the Python packages in the image and its own for everything else.

| Example | Shape |
| --- | --- |
| container-lambda | One Lambda image, Python lock, accepted risks for the lock and the base image |

Lock-only groups cannot be regenerated. Every locked component is conservatively
connected as direct root dependency. Add input files later to enable lock freshness
checks and precise direct dependency graphs.

PyInstaller evidence requires final artifact, for example:

```bash
tapio-build --project /path/to/repository --config /path/to/example.toml python sbom \
  --group combined --product tapio-analysis --output /tmp/product.cdx.json \
  --version 1.0.0 --artifact dist/product.exe --artifact-kind pyinstaller
```

A PyApp executable records the python-build-standalone CPython it embeds and
the PyApp launcher, with the patch applied to PyApp hashed into the launcher's
properties, in place of PyInstaller's interpreter and bootloader:

```bash
tapio-build --project /path/to/repository --config /path/to/example.toml python sbom \
  --group runtime --product tapio-rollview --output /tmp/product.cdx.json \
  --version 1.0.0 --artifact dist/product.exe --artifact-kind pyapp \
  --pyapp-version 0.31.0 --python-standalone-release 20261201 \
  --python-standalone-version 3.12.16 --pyapp-patch scripts/pyapp/pyapp-0.31.0-tapio.patch
```
