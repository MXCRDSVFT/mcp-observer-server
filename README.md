# MCP Observer Server

A local, read-only MCP file observer. Watchdog emits change notifications for paths explicitly subscribed to by an MCP session.

## Security scope

The server has no default watch root. Set `MCP_OBSERVER_ALLOWED_ROOTS` to one or more existing directories, separated by the platform path separator, before starting it. Every subscription and resource read is resolved against that allowlist; symlink escapes are rejected.

```sh
MCP_OBSERVER_ALLOWED_ROOTS="$HOME/CIN-Core:$HOME/CIN-Unfuckable-Log" python -m mcp_observer_server.server
```

The server does not watch the current working directory implicitly. With no allowed roots configured, file watching and reads are disabled.

Additional protections:

- A session can list and read only paths it explicitly subscribed to.
- A session cannot remove another session's subscription.
- Sensitive directories such as `.git`, `.aws`, `.ssh`, `.gnupg`, credential directories, and environment files are excluded.
- Directory listings are bounded; file reads are limited to 1 MiB and UTF-8 text.
- The observer emits change notifications only; it does not modify files or run commands.

## Installation and checks

Install the project and development extras using the project's Python packaging configuration. Run the local unit tests with:

```sh
pytest
```

The security-scope tests cover path allowlisting, symlink escape rejection, sensitive-file exclusion, and bounded text reads. They do not constitute a successful end-to-end test with a real MCP client; client transport compatibility still needs a local receipt.
