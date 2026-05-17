from __future__ import annotations

from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class ManifestHit(BaseModel):
    model_config = ConfigDict(frozen=True)

    path: Path
    ecosystem: str
    role: str  # "manifest" or "lockfile"


class StackProfile(BaseModel):
    model_config = ConfigDict(frozen=False)

    repo_path: Path
    hits: list[ManifestHit] = Field(default_factory=list)
    ecosystems: set[str] = Field(default_factory=set)
    lockfile_ecosystems: set[str] = Field(default_factory=set)

    def relevant_lockfiles(self) -> list[ManifestHit]:
        return [h for h in self.hits if h.role == "lockfile"]

    def relevant_manifests(self) -> list[ManifestHit]:
        return [h for h in self.hits if h.role == "manifest"]


class LocalCheckout(BaseModel):
    path: Path
    remote_url: str | None = None
    default_branch: str | None = None
    last_commit_iso: str | None = None


class Repo(BaseModel):
    name: str
    full_name: str | None = None
    description: str | None = None
    primary_language: str | None = None
    is_fork: bool = False
    is_archived: bool = False
    default_branch: str | None = None
    html_url: str | None = None
    clone_url: str | None = None
    updated_at: datetime | None = None
    has_remote: bool = False
    has_local: bool = False
    local_checkouts: list[LocalCheckout] = Field(default_factory=list)
    stack: StackProfile | None = None

    @property
    def primary_local_path(self) -> Path | None:
        if not self.local_checkouts:
            return None
        return self.local_checkouts[0].path


class InventorySnapshot(BaseModel):
    generated_at: datetime
    github_user: str
    local_roots: list[Path]
    repos: list[Repo]

    @property
    def remote_count(self) -> int:
        return sum(1 for r in self.repos if r.has_remote)

    @property
    def local_count(self) -> int:
        return sum(1 for r in self.repos if r.has_local)
