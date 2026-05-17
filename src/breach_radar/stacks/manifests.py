from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Role = Literal["manifest", "lockfile"]


@dataclass(frozen=True)
class ManifestPattern:
    ecosystem: str
    glob: str
    role: Role


# Order matters only for human readability; detection treats lockfiles as
# preferred scan inputs regardless of order.
MANIFEST_PATTERNS: tuple[ManifestPattern, ...] = (
    # npm
    ManifestPattern("npm", "package.json", "manifest"),
    ManifestPattern("npm", "package-lock.json", "lockfile"),
    ManifestPattern("npm", "npm-shrinkwrap.json", "lockfile"),
    ManifestPattern("npm", "pnpm-lock.yaml", "lockfile"),
    ManifestPattern("npm", "yarn.lock", "lockfile"),
    # pypi
    ManifestPattern("pypi", "pyproject.toml", "manifest"),
    ManifestPattern("pypi", "setup.py", "manifest"),
    ManifestPattern("pypi", "setup.cfg", "manifest"),
    ManifestPattern("pypi", "Pipfile", "manifest"),
    ManifestPattern("pypi", "requirements.txt", "manifest"),
    ManifestPattern("pypi", "requirements-*.txt", "manifest"),
    ManifestPattern("pypi", "Pipfile.lock", "lockfile"),
    ManifestPattern("pypi", "poetry.lock", "lockfile"),
    ManifestPattern("pypi", "uv.lock", "lockfile"),
    # cargo
    ManifestPattern("cargo", "Cargo.toml", "manifest"),
    ManifestPattern("cargo", "Cargo.lock", "lockfile"),
    # go
    ManifestPattern("go", "go.mod", "manifest"),
    ManifestPattern("go", "go.sum", "lockfile"),
    # maven / gradle
    ManifestPattern("maven", "pom.xml", "manifest"),
    ManifestPattern("gradle", "build.gradle", "manifest"),
    ManifestPattern("gradle", "build.gradle.kts", "manifest"),
    ManifestPattern("gradle", "gradle.lockfile", "lockfile"),
    # ruby
    ManifestPattern("ruby", "Gemfile", "manifest"),
    ManifestPattern("ruby", "Gemfile.lock", "lockfile"),
    # composer / php
    ManifestPattern("composer", "composer.json", "manifest"),
    ManifestPattern("composer", "composer.lock", "lockfile"),
    # dotnet
    ManifestPattern("dotnet", "*.csproj", "manifest"),
    ManifestPattern("dotnet", "*.fsproj", "manifest"),
    ManifestPattern("dotnet", "*.vbproj", "manifest"),
    ManifestPattern("dotnet", "packages.lock.json", "lockfile"),
    # container + CI (scanned for image refs / actions versions)
    ManifestPattern("docker", "Dockerfile", "manifest"),
    ManifestPattern("docker", "Dockerfile.*", "manifest"),
    ManifestPattern("docker", "*.dockerfile", "manifest"),
    ManifestPattern("docker", "docker-compose.yml", "manifest"),
    ManifestPattern("docker", "docker-compose.yaml", "manifest"),
    ManifestPattern("gha", ".github/workflows/*.yml", "manifest"),
    ManifestPattern("gha", ".github/workflows/*.yaml", "manifest"),
)


# Directories to never descend into when walking a repo for manifests.
PRUNE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        "build",
        "dist",
        "out",
        "target",
        "bin",
        "obj",
        ".gradle",
        ".idea",
        ".vscode",
        "vendor",
        "third_party",
        "coverage",
        "htmlcov",
    }
)
