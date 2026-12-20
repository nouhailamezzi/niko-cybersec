"""Generate a small, offline CycloneDX-labelled inventory for demo lockfiles."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

from niko.config import DATA_DIR

SAMPLE_NPM_LOCKFILE_PATH = DATA_DIR / "sample-package-lock.json"


def _pypi_components(lockfile_path: Path) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    for line in lockfile_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "==" not in stripped:
            continue
        name, version = stripped.split("==", 1)
        name = name.strip()
        version = version.strip()
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        components.append(
            {
                "name": name,
                "version": version,
                "ecosystem": "pypi",
                "purl": f"pkg:pypi/{quote(normalized, safe='-._')}@{quote(version, safe='._-')}",
            }
        )
    return components


def _npm_components(lockfile_path: Path) -> list[dict[str, Any]]:
    lock_data = json.loads(lockfile_path.read_text(encoding="utf-8"))
    packages = lock_data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError("npm package-lock.json must contain a packages object")

    components: list[dict[str, Any]] = []
    for package_path, details in packages.items():
        if not package_path or not package_path.startswith("node_modules/"):
            continue
        if not isinstance(details, dict) or not details.get("version"):
            continue
        name = str(details.get("name") or package_path.rsplit("node_modules/", 1)[-1])
        version = str(details["version"])
        components.append(
            {
                "name": name,
                "version": version,
                "ecosystem": "npm",
                "purl": f"pkg:npm/{quote(name, safe='@/-._')}@{quote(version, safe='._-')}",
            }
        )
    return components


def build_sbom(
    requirements_lock: Path,
    npm_lockfile: Path = SAMPLE_NPM_LOCKFILE_PATH,
    advisories_path: Path | None = None,
) -> dict[str, Any]:
    """Inventory both lockfiles and annotate exact synthetic advisory matches."""
    if advisories_path is None:
        advisories_path = DATA_DIR / "advisories.json"
    advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
    components = _pypi_components(requirements_lock) + _npm_components(npm_lockfile)

    for component in components:
        component["vulnerable"] = False
        component["advisory_id"] = None
        component["fixed_version"] = None
        for advisory in advisories:
            ecosystem = str(advisory.get("ecosystem", "pypi")).lower()
            vulnerable_versions = {
                str(version) for version in advisory.get("vulnerable_versions", [])
            }
            if (
                ecosystem == component["ecosystem"]
                and str(advisory.get("package", "")).lower() == component["name"].lower()
                and component["version"] in vulnerable_versions
            ):
                component["vulnerable"] = True
                component["advisory_id"] = str(advisory["id"])
                component["fixed_version"] = str(advisory["fixed_version"])
                break

    components.sort(key=lambda item: (item["ecosystem"], item["name"].lower(), item["version"]))
    ecosystems = sorted({component["ecosystem"] for component in components})
    vulnerable_count = sum(component["vulnerable"] for component in components)
    cyclonedx_components: list[dict[str, Any]] = []
    for component in components:
        properties = [
            {"name": "niko:ecosystem", "value": component["ecosystem"]},
            {"name": "niko:vulnerable", "value": str(component["vulnerable"]).lower()},
        ]
        if component["advisory_id"] is not None:
            properties.extend(
                [
                    {"name": "niko:advisory_id", "value": component["advisory_id"]},
                    {"name": "niko:fixed_version", "value": component["fixed_version"]},
                ]
            )
        cyclonedx_components.append(
            {
                "type": "library",
                "name": component["name"],
                "version": component["version"],
                "purl": component["purl"],
                "properties": properties,
            }
        )
    return {
        "format": "CycloneDX-1.5",
        "ecosystems": ecosystems,
        "components": components,
        "summary": {"total": len(components), "vulnerable": vulnerable_count},
        "cyclonedx": {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": cyclonedx_components,
        },
    }
