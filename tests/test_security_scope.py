from pathlib import Path

import pytest

from mcp_observer_server.server import (
    allowed_roots,
    is_sensitive_path,
    read_path_content,
    resolve_allowed_path,
)


def test_no_configured_roots_means_no_file_access(tmp_path, monkeypatch):
    monkeypatch.delenv("MCP_OBSERVER_ALLOWED_ROOTS", raising=False)
    assert allowed_roots() == ()
    with pytest.raises(PermissionError):
        resolve_allowed_path(tmp_path / "file.txt")


def test_only_paths_inside_explicit_roots_are_allowed(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    target = root / "source.py"
    target.write_text("safe", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("not allowed", encoding="utf-8")
    monkeypatch.setenv("MCP_OBSERVER_ALLOWED_ROOTS", str(root))

    assert resolve_allowed_path(target) == target.resolve()
    with pytest.raises(PermissionError):
        resolve_allowed_path(outside)


def test_symlink_escape_is_denied(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    link = root / "linked.txt"
    link.symlink_to(outside)
    monkeypatch.setenv("MCP_OBSERVER_ALLOWED_ROOTS", str(root))

    with pytest.raises(PermissionError):
        resolve_allowed_path(link)


def test_sensitive_paths_are_denied(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    (root / ".aws").mkdir(parents=True)
    (root / ".aws" / "credentials").write_text("not read", encoding="utf-8")
    (root / ".env.local").write_text("not read", encoding="utf-8")
    monkeypatch.setenv("MCP_OBSERVER_ALLOWED_ROOTS", str(root))

    assert is_sensitive_path(root / ".aws" / "credentials")
    with pytest.raises(PermissionError):
        resolve_allowed_path(root / ".aws" / "credentials")
    with pytest.raises(PermissionError):
        resolve_allowed_path(root / ".env.local")


def test_directory_listing_excludes_secret_entries(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "README.md").write_text("visible", encoding="utf-8")
    (root / ".env").write_text("secret", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".aws").mkdir()
    monkeypatch.setenv("MCP_OBSERVER_ALLOWED_ROOTS", str(root))

    listing = read_path_content(resolve_allowed_path(root))
    assert "README.md" in listing
    assert ".env" not in listing
    assert ".git" not in listing
    assert ".aws" not in listing


def test_large_and_binary_files_are_not_read(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    root.mkdir()
    large = root / "large.txt"
    large.write_bytes(b"x" * (1_048_577))
    binary = root / "binary.dat"
    binary.write_bytes(b"\xff\x00\xff")
    monkeypatch.setenv("MCP_OBSERVER_ALLOWED_ROOTS", str(root))

    with pytest.raises(ValueError, match="1 MiB"):
        read_path_content(resolve_allowed_path(large))
    with pytest.raises(ValueError, match="binary"):
        read_path_content(resolve_allowed_path(binary))
