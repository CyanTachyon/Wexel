# Changelog

All notable changes to Wexel will be documented in this file.

## [0.1.0] - 2027-01-01

### Added
- **Multi-arch Dockerized Linux WeChat 4.x Runtime (`amd64` & `arm64`)**: Ubuntu 24.04 container with `Xvfb` (`1280×800 @ 96 DPI`), `openbox`, `dbus`, `x11vnc`, `noVNC`, persistent `/data` volume (`machine-id` + WeChat home), and build-time fetch of official Linux WeChat `.deb` packages.
- **Hybrid Dual-Read Engine (`WEXEL_READ_BACKEND=auto`)**:
  - Zero-privilege parent launcher (`wexel.launcher`) recovers HMAC-SHA512 verified SQLCipher 4 keys without `SYS_PTRACE` across `arm64` and `x86_64` (including Yama `ptrace_scope=1` hosts).
  - Read-only committed WAL overlay snapshot reader with `zstd` decompression, `refermsg` quote/link XML parsing, and monotonic `(create_time, local_id)` event streaming.
  - V2 AES-128-ECB + XOR and legacy XOR `.dat` image attachment decoding (`GET /v1/media/{target}/{local_id}` and MCP `wechat_get_image`) with `wxgf` thumbnail fallback.
  - Automatic fallback to `RapidOCR` visual sidebar/chat reading.
- **Closed-Loop Verified GUI Sending & Safety Guardrails**:
  - Deny-by-default contact/group allowlist (`WEXEL_ALLOWLIST`), sliding-window rate limit (`WEXEL_RATE_LIMIT_PER_MIN`), pre-send OCR header verification with Emoji/NFKC normalization, caret-immune input-box paste verification, and post-send DB/UI delivery confirmation with retry (`502 delivery_unverified` on failure).
  - Automatic saved-account login click and expired QR refresh (`WEXEL_AUTO_CLICK_LOGIN=true`).
- **REST, WebSocket, Webhook & Native MCP Server**:
  - FastAPI gateway (`/health`, `/v1/status`, `/v1/qr`, `/v1/screenshot`, `/v1/ocr`, `/v1/chats`, `/v1/messages`, `/v1/media/{target}/{local_id}`, `/v1/send`, `/v1/send-image`, `/v1/send-image-base64`, `/v1/events/recent`, `/v1/action`, `WS /v1/events`) with optional Bearer token auth.
  - Streamable HTTP MCP 2.x endpoint (`/mcp`) exposing 8 WeChat tools.
