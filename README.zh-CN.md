# a2a

**连接你拥有的每一个 Agent - 无处不在。** a2a 是一个 Rust 单二进制程序，把你运行 AI 编码 Agent 的每一台机器变成一个具名的 mesh。它使用 A2A 标准并桥接 MCP，让 Claude Code、Codex、Gemini、OpenCode 和 Antigravity 在笔记本、台式机和服务器之间委派任务 - 无需开放端口、无需 VPN、零运行时依赖。

[English](README.md) | [Tiếng Việt](README.vi.md) | 简体中文

---

## 为什么选择 a2a？

你的 Agent 被困在一台机器上。如果你在笔记本上运行 OpenCode、在台式机上运行 Antigravity、在 Linux 机器上运行 Claude Code，你就只能在多个 SSH 会话之间来回切换、在终端之间粘贴提示词。

a2a 把这些机器变成一个带名字的 mesh：

- **一个协议，多种后端** - OpenCode、Antigravity、Claude Code、Codex 和 Gemini 共用同一个 A2A 端点，每台机器保留自己的 CLI 和会话。
- **远程派发** - `a2a send backend "review the auth module"` 路由任务、流式返回进度，并可返回一条命令即可应用的 patch。
- **智能调度** - `@auto` 根据延迟和能力选择最佳节点；异步任务通过 TTL、取消和完整审计日志在断连后依然存活。
- **零配置网络** - Iroh P2P QUIC 无需开放端口即可穿透 NAT；同时支持局域网、SSH 隧道、Tailscale、WireGuard/Headscale 和 Cloudflare Tunnel。
- **单一二进制** - 工作机只需要这个二进制，不需要 Python、Node 或虚拟环境。
- **安全优先** - 每个 peer 的 Bearer token、带盐的调用者身份、权限模式（`plan` / `safe-auto` / `yolo`）、Prometheus 指标和权限为 `0600` 的结构化审计日志。

## 快速开始

```bash
# macOS / Linux
curl -fsSL https://a2a.bizbox.asia/install.sh | sh

# 或从源码构建
git clone https://github.com/bizbox-asia/a2a && cd a2a
cargo build --release
```

在当前 workspace 启动节点：

```bash
a2a init --name my-node --mode opencode --workspace .
a2a setup-mcp --target opencode     # 或 antigravity | claude | generic
a2a doctor
a2a serve --name my-node
```

30 秒内试用 4 个本地节点：

```bash
a2a serve --mode mock
```

## 支持的 Agent 宿主

| 宿主 | `init --mode` / `setup-mcp --target` |
| --- | --- |
| OpenCode | `opencode` |
| Antigravity | `antigravity` |
| Claude Code | `claude` |
| OpenAI Codex | `codex` |
| Google Gemini | `gemini` |
| 任意 stdio MCP 客户端 | `generic` |

## 传输方式

`iroh`（P2P QUIC，默认）· `lan` · SSH 隧道 · `tailscale` · `wireguard`/`headscale` · Cloudflare Tunnel · `http`/`https`

## 平台

macOS（Intel 与 Apple Silicon）· Linux · Windows

## 文档

- 完整 CLI 参考、部署指南与架构：[a2a.bizbox.asia](https://a2a.bizbox.asia)
- 更新日志：[CHANGELOG.md](CHANGELOG.md)
- 安全策略：[SECURITY.md](SECURITY.md)

## 致谢

- **[Iroh](https://iroh.computer)** - P2P QUIC 传输、中继与发现。a2a 的零配置 mesh 得益于该项目。

## 许可证

见 [LICENSE](LICENSE) 和 [COMMERCIAL.md](COMMERCIAL.md)。
