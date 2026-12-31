# Wexel

[![CI](https://github.com/CyanTachyon/Wexel/actions/workflows/ci.yml/badge.svg)](https://github.com/CyanTachyon/Wexel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Arch: amd64 | arm64](https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-blue.svg)](#highlights)
[![MCP: Streamable HTTP](https://img.shields.io/badge/MCP-Streamable%20HTTP-purple.svg)](#mcp-server-integration)

**Dockerized headless GUI bridge & MCP server for official Linux WeChat 4.x.**

Wexel (`We` + `Pixel`) runs the official Linux WeChat 4.x desktop client inside an isolated, pixel-reproducible virtual display (`Xvfb` + `openbox` + `noVNC`), combining **lossless read-only SQLCipher 4 + WAL message reading** (with automatic `RapidOCR` visual fallback), **guarded GUI message sending**, REST + WebSocket APIs, and a native Streamable HTTP MCP Server.

> [!IMPORTANT]
> **Compliance & Safety Notice**: Wexel does **not** reverse-engineer private network protocols, inject code into WeChat, modify WeChat databases, or redistribute Tencent binaries. Official Linux WeChat `.deb` packages (`amd64` / `arm64`) are fetched directly from Tencent during `docker build`. Outbound actions use official GUI interaction only; inbound reading uses read-only SQLCipher queries (or pure visual OCR via `WEXEL_READ_BACKEND=ocr`). Please use responsibly and prefer a dedicated secondary account.

## Highlights

- **Native Multi-Arch (`amd64` & `arm64`)**: Runs natively on Apple Silicon Macs, ARM servers, and x86_64 Linux hosts.
- **Hybrid Dual-Read Engine (`WEXEL_READ_BACKEND=auto`)**:
  - **SQLCipher 4 Read-Only + WAL Watch (Primary)**: Lossless UTF-8 & emoji text, `zstd` decompression, exact group sender identity (`sender_id` + nickname/remark), quoted replies (`refermsg`), V2/XOR `.dat` image decoding, monotonic `local_id`/`server_id` deduplication, zero GUI focus stealing, works even on muted groups — using a zero-privilege parent launcher without requiring `SYS_PTRACE`.
  - **RapidOCR Visual Engine (Automatic Fallback / `ocr` Mode)**: Zero process memory access, works out of the box even if WeChat changes internal storage format.
- **Closed-Loop Verified GUI Delivery**:
  - Re-focuses WeChat before every paste, verifies non-caret pixel change in the input box before pressing `Return`, and confirms real outgoing delivery in DB/UI with automatic retry (`502 delivery_unverified` on failure — never silent false `200 OK`).
  - Built-in auto-login helper (`WEXEL_AUTO_CLICK_LOGIN=true`) clicks saved-account Login and refreshes expired QR codes automatically.
- **Pixel-Deterministic Virtual Display**: Fixed `1280×800 @ 96 DPI` with bundled CJK + color emoji fonts; calibrated for official Linux WeChat 4.1+.
- **Persistent Device Fingerprint**: Single `./data` volume persists `/etc/machine-id`, `.xwechat`, `xwechat_files`, and `0600` verified DB keys across rebuilds and host migrations.
- **First-Class Safety Guardrails**:
  - **Deny-by-default allowlist** (`WEXEL_ALLOWLIST`, defaults to `文件传输助手` only; accepts remark, nickname, or `wxid`/`@chatroom`)
  - **Pre-send OCR header verification** (refuses with `409 header_mismatch` if active chat doesn't strictly match target)
  - **Sliding-window rate limiter** (`WEXEL_RATE_LIMIT_PER_MIN`)
  - **Global X11 mutex** so concurrent sends and GUI actions never collide
- **Native MCP + REST + WebSocket + Computer Use Fallback**: Plug directly into Antigravity, Claude, OpenClaw, or custom AI agents.

## Architecture

```text
+----------------------------------------------------------------------+
|  Wexel Container (Ubuntu 24.04 · amd64 / arm64 · 1280x800 @ 96 DPI)  |
|                                                                      |
|  1. Display   : Xvfb :99 + openbox + dbus + x11vnc + noVNC (:6080)   |
|  2. Client    : Official Linux WeChat 4.x (persistent /data volume)  |
|  3. Read Layer: Read-only SQLCipher 4 + WAL watch (auto OCR fallback)|
|  4. Send Layer: Single-lock X11 + RapidOCR header verify + Allowlist |
|  5. Gateway   : FastAPI REST (:8787) + WebSocket (/v1/events)        |
|                 + Native Streamable HTTP MCP Server (/mcp)           |
+----------------------------------------------------------------------+
```

## Quick Start

```bash
cp .env.example .env
# Edit WEXEL_ALLOWLIST (comma-separated) and optional WEXEL_API_TOKEN / WEXEL_VNC_PASSWORD
docker compose up -d --build
```

1. **Log in**: Open `http://127.0.0.1:6080/vnc.html` (or view the cropped QR PNG at `http://127.0.0.1:8787/v1/qr`) and scan with your WeChat mobile app.
2. **Check status**:
   ```bash
   curl http://127.0.0.1:8787/v1/status
   ```
3. **Dry-run & send** (verifies allowlist + navigates to target + verifies OCR header):
   ```bash
   curl -X POST http://127.0.0.1:8787/v1/send \
     -H "Content-Type: application/json" \
     -d '{"target":"文件传输助手","text":"Hello from Wexel!","dry_run":true}'
   ```

## MCP Server Integration

Wexel exposes a native Streamable HTTP MCP server at **`http://127.0.0.1:8787/mcp`** with 8 tools:
`wechat_status`, `wechat_list_chats`, `wechat_read_messages`, `wechat_get_image`, `wechat_send_text`, `wechat_recent_events`, `wechat_ocr_screen`, and `wechat_ui_action`.

```json
{
  "mcpServers": {
    "wexel": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_WEXEL_API_TOKEN"
      }
    }
  }
}
```

*(Omit `headers` if `WEXEL_API_TOKEN` is left empty on localhost.)*

## HTTP & WebSocket Reference

| Endpoint | Description |
| --- | --- |
| `GET /health` | Container liveness check (unauthenticated) |
| `GET /v1/status` | UI state (`starting` / `login_qr` / `login_saved` / `login_confirm` / `main`), window geometry, guardrails |
| `GET /v1/qr` | Cropped login QR code PNG |
| `GET /v1/screenshot` | Full virtual screen or cropped region (`?x=&y=&w=&h=`) PNG |
| `GET /v1/ocr` | RapidOCR bounding boxes and text for full screen or region |
| `GET /v1/chats` | Visible sidebar chats with unread badge indicators |
| `GET /v1/messages` | OCR/DB-parsed incoming/outgoing messages (`?target=&limit=20`) |
| `GET /v1/media/{target}/{local_id}` | Decoded image bytes (`image/png`, `image/jpeg`, ...) for `type=3` image messages (`?wait=2.5&fetch_gui=false`) |
| `POST /v1/send` | Guarded text send (`{target, text, dry_run}`) |
| `POST /v1/send-image` | Guarded multipart PNG upload (`target`, `file`, `dry_run`) |
| `POST /v1/send-image-base64` | Guarded base64 PNG send (`{target, image_base64, dry_run}`) |
| `POST /v1/action` | Low-level Computer Use fallback (`click`, `double_click`, `scroll`, `hotkey`, `paste`) |
| `WS /v1/events` | Real-time push stream (`state_changed`, `message_received`) |
| `GET /v1/events/recent` | Recent captured incoming message & state events (`?limit=20`) |
| `POST /mcp` | Streamable HTTP MCP endpoint |

## Tips & Known Boundaries

- **Emoji Nicknames**: Wexel automatically normalizes skipped emojis (e.g. `Alice🍥` ↔ `Alice`) and NFKC enclosed CJK symbols (e.g. `测试🉐` ↔ `测试得`). For pure-emoji nicknames or visually ambiguous boxed symbols (such as `🈶`), set a plain-text **Remark (备注名)** in WeChat for 100% deterministic matching.
- **Desktop Mutual Exclusion**: Official Linux WeChat counts as a desktop login, so logging in with a primary account will sign out macOS/Windows WeChat. Use a secondary account for 24/7 bot operation.
- **Host Migration**: Keep `WEXEL_HOSTNAME` unchanged and copy `./data` to your target host (e.g. an x86_64 Linux server), then run `docker compose up -d --build`.

## Development & Tests

```bash
# Run unit tests inside the container venv (no host Python deps required)
docker cp tests wexel:/tmp/tests \
  && docker exec -u wexel wexel /opt/wexel/.venv/bin/pytest -v -c /opt/wexel/pyproject.toml /tmp/tests \
  && docker exec wexel rm -rf /tmp/tests
```

## License

MIT
