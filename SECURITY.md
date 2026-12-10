# Security Policy

## Supported Versions

`a2a` is currently pre-1.0 (`0.9.x`). Security fixes are applied to `main` and included in the next minor/patch release.

## Reporting a Vulnerability

Please report security vulnerabilities privately before opening a public issue:

- **Email:** `sales@bizbox.asia` (subject: `[SECURITY] a2a vulnerability report`)
- Include steps to reproduce, affected version/commit, and potential impact.

We will acknowledge receipt within 48 hours and coordinate a fix before public disclosure.

## Security Model Summary

- **Fail-closed defaults:** Constant-time Bearer token comparison, IP/CIDR (`--allow-ip`) and Iroh peer (`--allow-peer-id`) allowlists, TLS 1.3 via `rustls`, and `0600` token/key files.
- **Permission ceiling:** Servers enforce `--permission-mode` (`plan < safe-auto < yolo`); remote callers cannot escalate above the configured ceiling.
- **SSRF & transport caps:** Custom DNS-level SSRF resolver (`SsrfSafeResolver`), redirect policy, per-IP/peer rate limiting (`429`), request body size caps (`413`), and bounded Iroh connections.
- **Safe patch handoff:** `a2a patch` pre-validates diffs to reject path traversal (`..`), symlinks (`120000`), `.git` metadata, and binary patches by default.
- **Known limits:** Unsigned binaries on macOS/Windows; pre-1.0 single-operator/team scope (not a multi-tenant SaaS control plane).
