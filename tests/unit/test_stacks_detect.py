from __future__ import annotations

from pathlib import Path

from repo_security_suite.stacks.detect import detect_stack


def _touch(p: Path, content: str = "") -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def test_detect_npm_with_lockfile(tmp_path: Path) -> None:
    _touch(tmp_path / "package.json", '{"name":"x"}')
    _touch(tmp_path / "package-lock.json", "{}")
    profile = detect_stack(tmp_path)
    assert "npm" in profile.ecosystems
    assert "npm" in profile.lockfile_ecosystems
    roles = {(h.ecosystem, h.role) for h in profile.hits}
    assert ("npm", "manifest") in roles
    assert ("npm", "lockfile") in roles


def test_detect_python_multi_manifests(tmp_path: Path) -> None:
    _touch(tmp_path / "pyproject.toml", "[project]\nname='x'\n")
    _touch(tmp_path / "requirements.txt", "httpx>=0.27\n")
    _touch(tmp_path / "uv.lock", "")
    profile = detect_stack(tmp_path)
    assert profile.ecosystems == {"pypi"}
    assert "pypi" in profile.lockfile_ecosystems


def test_detect_skips_node_modules(tmp_path: Path) -> None:
    _touch(tmp_path / "package.json", "{}")
    _touch(tmp_path / "node_modules" / "evil" / "package.json", "{}")
    profile = detect_stack(tmp_path)
    npm_manifests = [h for h in profile.hits if h.ecosystem == "npm" and h.role == "manifest"]
    assert len(npm_manifests) == 1
    assert "node_modules" not in npm_manifests[0].path.parts


def test_detect_gha_workflow(tmp_path: Path) -> None:
    _touch(tmp_path / ".github" / "workflows" / "ci.yml", "name: ci\n")
    profile = detect_stack(tmp_path)
    assert "gha" in profile.ecosystems


def test_detect_docker_and_csproj(tmp_path: Path) -> None:
    _touch(tmp_path / "Dockerfile", "FROM alpine\n")
    _touch(tmp_path / "app.csproj", "<Project/>")
    profile = detect_stack(tmp_path)
    assert {"docker", "dotnet"}.issubset(profile.ecosystems)


def test_detect_empty_dir(tmp_path: Path) -> None:
    profile = detect_stack(tmp_path)
    assert profile.hits == []
    assert profile.ecosystems == set()
