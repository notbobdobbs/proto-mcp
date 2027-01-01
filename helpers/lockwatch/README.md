# protonmcp-lockwatch

Screen-lock and sleep watcher used by the daemon.

## Build

From the repo root:

```sh
make lockwatch
```

Requires macOS with the Swift toolchain (`xcode-select --install`).
Local development uses an ad-hoc signature unless `proto-mcp local signing`
exists; `make lockwatch` then signs with that identity. Gatekeeper allows
binaries built locally without complaint.
