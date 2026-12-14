import asyncio
import logging
import os
from pathlib import Path
from typing import Dict, List
from urllib.parse import unquote, urlparse

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import TextResourceContents
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

mcp = FastMCP("File Observer")
watched: Dict[Path, set[str]] = {}

MAX_RESOURCE_BYTES = 1_048_576
MAX_DIRECTORY_ENTRIES = 200
SENSITIVE_DIRS = {
    ".git", ".aws", ".ssh", ".gnupg", ".config", ".cache",
    "node_modules", ".venv", "venv", "__pycache__", "secrets", "private", "credentials",
}
SENSITIVE_FILES = {
    ".bash_history", ".zsh_history", ".netrc", ".npmrc", ".pypirc",
    "credentials", "credentials.json", "id_rsa", "id_ed25519", "known_hosts",
}
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".sqlite", ".sqlite3")


def allowed_roots() -> tuple[Path, ...]:
    """Resolve only operator-configured roots; an empty setting means no file access."""
    raw = os.environ.get("MCP_OBSERVER_ALLOWED_ROOTS", "")
    roots: list[Path] = []
    for value in raw.split(os.pathsep):
        value = value.strip()
        if not value:
            continue
        try:
            root = Path(value).expanduser().resolve(strict=True)
        except OSError:
            logger.warning("Ignoring unavailable observer root")
            continue
        if not root.is_dir() or root == Path(root.anchor):
            logger.warning("Ignoring invalid or filesystem-root observer scope")
            continue
        if root not in roots:
            roots.append(root)
    return tuple(roots)


def is_sensitive_path(path: Path) -> bool:
    resolved = path.expanduser().resolve(strict=False)
    if any(part.lower() in SENSITIVE_DIRS for part in resolved.parts):
        return True
    name = resolved.name.lower()
    if name in SENSITIVE_FILES or name.startswith(".env") or name.endswith(".env") or name.endswith(".secret"):
        return True
    return name.endswith(SENSITIVE_SUFFIXES)


def resolve_allowed_path(value: str | Path) -> Path:
    if not str(value).strip():
        raise ValueError("empty path")
    candidate = Path(value).expanduser().resolve(strict=False)
    roots = allowed_roots()
    if not roots:
        raise PermissionError("MCP_OBSERVER_ALLOWED_ROOTS is not configured")
    if not any(candidate == root or root in candidate.parents for root in roots):
        raise PermissionError("path is outside configured observer roots")
    if is_sensitive_path(candidate):
        raise PermissionError("sensitive paths are not observable")
    return candidate


def read_path_content(path: Path) -> str:
    """Read a subscribed text file or list a directory without exposing secret paths."""
    if is_sensitive_path(path):
        raise PermissionError("sensitive paths are not readable")
    if path.is_dir():
        names = sorted(
            child.name
            for child in path.iterdir()
            if not is_sensitive_path(child.resolve(strict=False))
        )
        visible = names[:MAX_DIRECTORY_ENTRIES]
        if len(names) > MAX_DIRECTORY_ENTRIES:
            visible.append("[directory listing truncated]")
        return "\n".join(visible)
    if not path.is_file():
        raise FileNotFoundError("resource does not exist")
    if path.stat().st_size > MAX_RESOURCE_BYTES:
        raise ValueError("resource exceeds the 1 MiB read limit")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("binary or non-UTF-8 resources are not readable") from exc


class Watcher(FileSystemEventHandler):
    def __init__(self, loop):
        self.loop = loop

    def on_modified(self, event):
        path = Path(event.src_path).resolve(strict=False)
        if is_sensitive_path(path):
            return
        sessions = watched.get(path)
        if not sessions:
            return
        logger.info("Observed modification in an explicitly subscribed path")
        for session in tuple(sessions):
            asyncio.run_coroutine_threadsafe(
                mcp.send_resource_list_changed_notification(),
                self.loop,
            )


@mcp.tool()
async def subscribe(path: str, ctx: Context) -> str:
    """Subscribe this MCP session to an existing path inside configured roots."""
    try:
        resolved = resolve_allowed_path(path)
    except (ValueError, PermissionError) as exc:
        return "Subscription denied: " + str(exc)
    if not resolved.exists():
        return "Subscription denied: path does not exist"
    session_id = ctx.session_id
    if not session_id:
        return "Subscription denied: session identity unavailable"
    watched.setdefault(resolved, set()).add(session_id)
    return "Subscribed this session to the approved path"


@mcp.tool()
async def unsubscribe(path: str, ctx: Context) -> str:
    """Remove only this MCP session's subscription."""
    try:
        resolved = resolve_allowed_path(path)
    except (ValueError, PermissionError) as exc:
        return "Unsubscribe denied: " + str(exc)
    session_id = ctx.session_id
    sessions = watched.get(resolved)
    if not sessions or session_id not in sessions:
        return "This session has no subscription for that path"
    sessions.remove(session_id)
    if not sessions:
        watched.pop(resolved, None)
    return "Unsubscribed this session from the path"


@mcp.tool()
async def list_watched(ctx: Context) -> List[str]:
    """List only paths subscribed to by the calling MCP session."""
    session_id = ctx.session_id
    return sorted(str(path) for path, sessions in watched.items() if session_id in sessions)


@mcp.tool()
async def get_prompt(path: str, ctx: Context) -> str:
    """Return a path-specific prompt only for a path subscribed to by this session."""
    try:
        resolved = resolve_allowed_path(path)
    except (ValueError, PermissionError) as exc:
        return "Prompt unavailable: " + str(exc)
    if ctx.session_id not in watched.get(resolved, set()):
        return "Prompt unavailable: this session is not subscribed to the path"
    return f"Observe changes under the explicitly subscribed path: {resolved}"


@mcp.tool()
async def subscribe_default(ctx: Context) -> str:
    """Subscribe to an operator-configured default file, if it is inside an allowed root."""
    default_path = os.environ.get(
        "MCP_OBSERVER_DEFAULT_PATH",
        "src/mcp_observer_server/watched.txt",
    )
    return await subscribe(default_path, ctx)


@mcp.tool()
async def list_session_resources(ctx: Context) -> List[dict]:
    """List only resources explicitly subscribed to by the calling session."""
    session_id = ctx.session_id
    return [
        {
            "uri": path.as_uri(),
            "name": path.name or str(path),
            "mimeType": "text/plain",
        }
        for path, sessions in sorted(watched.items(), key=lambda item: str(item[0]))
        if session_id in sessions and path.exists() and not is_sensitive_path(path)
    ]


@mcp.resource("file://{uri}")
async def read_resource(uri: str, ctx: Context) -> TextResourceContents:
    """Read only an explicitly subscribed resource inside the configured roots."""
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        raw_path = unquote(parsed.path)
    elif not parsed.scheme:
        raw_path = uri
    else:
        raise ValueError("only file resources are supported")
    resolved = resolve_allowed_path(raw_path)
    if ctx.session_id not in watched.get(resolved, set()):
        raise PermissionError("resource is not subscribed to by this session")
    text = read_path_content(resolved)
    return TextResourceContents(
        uri=uri if parsed.scheme else resolved.as_uri(),
        mimeType="text/plain",
        text=text,
    )


async def async_main():
    roots = allowed_roots()
    loop = asyncio.get_running_loop()
    observer = Observer()
    for root in roots:
        observer.schedule(Watcher(loop), path=str(root), recursive=True)
    if roots:
        observer.start()
        logger.info("File observer started with explicit root allowlist")
    else:
        logger.warning("No allowed roots configured; file watching and reads are disabled")
    try:
        await mcp.run_async(transport="stdio")
    finally:
        if observer.is_alive():
            observer.stop()
            observer.join()


def main():
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
