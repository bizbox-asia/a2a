# a2a

**Connect every agent you have - anywhere.** a2a is a single Rust binary that turns every machine running your AI coding agents into one named mesh. Speaking the A2A standard with an MCP bridge, it lets Claude Code, Codex, Gemini, OpenCode, and Antigravity delegate tasks across laptops, desktops, and servers—no open ports, no VPN, and zero runtime dependencies.

English | [Tiếng Việt](README.vi.md) | [简体中文](README.zh-CN.md)

---

## Why a2a?

Your agents are trapped on one machine. If you run OpenCode on a laptop, Antigravity on a desktop and Claude Code on a Linux box, you end up juggling SSH sessions and pasting prompts between terminals.

a2a turns those machines into one named mesh:

- **One protocol, many backends** - OpenCode, Antigravity, Claude Code, Codex and Gemini behind the same A2A endpoint, each machine keeping its own CLI and sessions.
- **Remote dispatch** - `a2a send backend "review the auth module"` routes the task, streams progress back and can return a patch you apply with one command.
- **Smart routing** - `@auto` picks the best node by latency and capability; async tasks survive disconnects with TTL, cancellation and a full audit trail.
- **Zero-config networking** - Iroh P2P QUIC crosses NAT with no open ports; plain LAN, SSH tunnels, Tailscale, WireGuard/Headscale and Cloudflare Tunnel are supported too.
- **Single binary** - workers need nothing but the binary. No Python, no Node, no virtualenv.
- **Security first** - per-peer bearer tokens, salted caller identity, permission modes (`plan` / `safe-auto` / `yolo`), Prometheus metrics and structured audit logs written `0600`.

## Quick start

```bash
# macOS / Linux
curl -fsSL https://a2a.bizbox.asia/install.sh | sh

# or build from source
git clone https://github.com/bizbox-asia/a2a && cd a2a
cargo build --release
```

Start a node in this workspace:

```bash
a2a init --name my-node --mode opencode --workspace .
a2a setup-mcp --target opencode     # or antigravity | claude | generic
a2a doctor
a2a serve --name my-node
```

Try 4 local nodes in 30 seconds:

```bash
a2a serve --mode mock
```

## Agent hosts

| Host | `init --mode` / `setup-mcp --target` |
| --- | --- |
| OpenCode | `opencode` |
| Antigravity | `antigravity` |
| Claude Code | `claude` |
| OpenAI Codex | `codex` |
| Google Gemini | `gemini` |
| Any stdio MCP client | `generic` |

## Transports

`iroh` (P2P QUIC, default) · `lan` · `ssh` tunnel · `tailscale` · `wireguard`/`headscale` · `cloudflare` tunnel · `http`/`https`

## Platforms

macOS (Intel & Apple Silicon) · Linux · Windows

## Documentation

- Full CLI reference, deployment guides and architecture: [a2a.bizbox.asia](https://a2a.bizbox.asia)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Security policy: [SECURITY.md](SECURITY.md)

## Thanks

- **[Iroh](https://iroh.computer)** - P2P QUIC transport, relay and discovery. a2a's zero-config mesh exists because of it.

## License

See [LICENSE](LICENSE) and [COMMERCIAL.md](COMMERCIAL.md).
