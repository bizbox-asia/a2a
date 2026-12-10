# a2a

**Kết nối mọi agent bạn có - ở bất kỳ đâu.** a2a là một binary Rust duy nhất biến mọi máy đang chạy AI coding agent của bạn thành một mesh có tên. Nói chuẩn A2A với cầu MCP, nó cho phép Claude Code, Codex, Gemini, OpenCode và Antigravity giao việc qua laptop, desktop và server - không mở port, không VPN, không phụ thuộc runtime.

[English](README.md) | Tiếng Việt | [简体中文](README.zh-CN.md)

---

## Vì sao dùng a2a?

Agent của bạn đang bị nhốt trên một máy. Nếu bạn chạy OpenCode trên laptop, Antigravity trên desktop và Claude Code trên máy Linux, bạn sẽ phải chuyển qua lại giữa các phiên SSH và dán prompt giữa các terminal.

a2a biến những máy đó thành một mesh có tên:

- **Một giao thức, nhiều backend** - OpenCode, Antigravity, Claude Code, Codex và Gemini sau cùng một endpoint A2A, mỗi máy vẫn giữ CLI và phiên riêng.
- **Giao việc từ xa** - `a2a send backend "review module auth"` định tuyến task, stream tiến trình về và có thể trả về patch áp dụng bằng một lệnh.
- **Điều phối thông minh** - `@auto` chọn node tốt nhất theo độ trễ và năng lực; task async sống sót qua mất kết nối với TTL, hủy và audit trail đầy đủ.
- **Mạng zero-config** - Iroh P2P QUIC xuyên NAT không cần mở port; hỗ trợ thêm LAN, SSH tunnel, Tailscale, WireGuard/Headscale và Cloudflare Tunnel.
- **Một binary** - máy worker chỉ cần binary. Không Python, không Node, không virtualenv.
- **Bảo mật là ưu tiên** - bearer token từng peer, định danh caller có salt, permission mode (`plan` / `safe-auto` / `yolo`), Prometheus metrics và audit log ghi với quyền `0600`.

## Bắt đầu nhanh

```bash
# macOS / Linux
curl -fsSL https://a2a.bizbox.asia/install.sh | sh

# hoặc build từ source
git clone https://github.com/bizbox-asia/a2a && cd a2a
cargo build --release
```

Khởi tạo node trong workspace hiện tại:

```bash
a2a init --name my-node --mode opencode --workspace .
a2a setup-mcp --target opencode     # hoặc antigravity | claude | generic
a2a doctor
a2a serve --name my-node
```

Thử 4 node cục bộ trong 30 giây:

```bash
a2a serve --mode mock
```

## Agent host hỗ trợ

| Host | `init --mode` / `setup-mcp --target` |
| --- | --- |
| OpenCode | `opencode` |
| Antigravity | `antigravity` |
| Claude Code | `claude` |
| OpenAI Codex | `codex` |
| Google Gemini | `gemini` |
| Bất kỳ MCP client stdio | `generic` |

## Transport

`iroh` (P2P QUIC, mặc định) · `lan` · SSH tunnel · `tailscale` · `wireguard`/`headscale` · Cloudflare Tunnel · `http`/`https`

## Nền tảng

macOS (Intel & Apple Silicon) · Linux · Windows

## Tài liệu

- Tham chiếu CLI đầy đủ, hướng dẫn deploy và kiến trúc: [a2a.bizbox.asia](https://a2a.bizbox.asia)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Chính sách bảo mật: [SECURITY.md](SECURITY.md)

## Cảm ơn

- **[Iroh](https://iroh.computer)** - transport P2P QUIC, relay và discovery. Mesh zero-config của a2a có được nhờ dự án này.

## Giấy phép

Xem [LICENSE](LICENSE) và [COMMERCIAL.md](COMMERCIAL.md).
