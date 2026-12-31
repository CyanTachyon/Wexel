from __future__ import annotations

import base64
import hmac
import logging
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

from fastapi import FastAPI, File, Form, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from wexel import __version__
from wexel.config import Settings
from wexel.engine import WexelEngine
from wexel.guard import GuardError
from wexel.x11 import Rect

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
logger = logging.getLogger("wexel.server")

settings = Settings()
engine = WexelEngine(settings)


def _token_valid(candidate: str | None) -> bool:
    if not settings.api_token:
        return True
    if not candidate:
        return False
    return hmac.compare_digest(candidate, settings.api_token)


def _extract_bearer(header_val: str | None) -> str | None:
    if not header_val:
        return None
    parts = header_val.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _build_mcp() -> tuple[Any, Any]:
    if not settings.enable_mcp:
        return None, None
    tool_error_cls: type[Exception] = RuntimeError
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
        from mcp.server.transport_security import TransportSecuritySettings

        server = MCPServer("wexel")
        tool_error_cls = ToolError
        use_v2 = True
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP  # type: ignore[no-redef]

            server = FastMCP("wexel", stateless_http=True)
            use_v2 = False
        except Exception as exc:
            logger.warning("MCP disabled due to import error: %s", exc)
            return None, None

    async def _call(coro: Any) -> Any:
        try:
            return await coro
        except GuardError as exc:
            raise tool_error_cls(f"{exc.code}: {exc.message}") from exc

    @server.tool()
    async def wechat_status() -> dict[str, Any]:
        """Return WeChat UI login state, window geometry, and guardrail settings."""
        return await _call(engine.get_status())

    @server.tool()
    async def wechat_list_chats() -> list[dict[str, Any]]:
        """List visible chats from the WeChat sidebar with unread flags."""
        return await _call(engine.list_chats())

    @server.tool()
    async def wechat_read_messages(target: str | None = None, limit: int = 20) -> dict[str, Any]:
        """Read recent OCR-extracted messages from the active chat or a specific target chat."""
        return await _call(engine.read_messages(target=target, limit=limit))

    @server.tool()
    async def wechat_send_text(target: str, text: str, dry_run: bool = False) -> dict[str, Any]:
        """Send a text message to an allowlisted WeChat contact or group with OCR header verification."""
        return await _call(engine.send_text(target=target, text=text, dry_run=dry_run))

    @server.tool()
    async def wechat_ocr_screen(
        x: int | None = None,
        y: int | None = None,
        width: int | None = None,
        height: int | None = None,
    ) -> list[dict[str, Any]]:
        """Run local RapidOCR on the virtual WeChat screen or a cropped region."""
        region = Rect(x, y, width, height) if None not in (x, y, width, height) else None
        return await _call(engine.ocr_screen(region=region))

    @server.tool()
    async def wechat_get_image(
        target: str,
        local_id: int,
        fetch_gui: bool = False,
    ) -> dict[str, Any]:
        """Download and decode a received or sent WeChat image message as base64."""
        mime, data, variant = await _call(engine.get_media(target=target, local_id=local_id, fetch_gui=fetch_gui))
        return {
            "mime_type": mime,
            "variant": variant,
            "size": len(data),
            "image_base64": base64.b64encode(data).decode("ascii"),
        }

    @server.tool()
    async def wechat_recent_events(limit: int = 20) -> list[dict[str, Any]]:
        """Return recently captured incoming message and UI state change events."""
        return engine.recent_events(limit=limit)

    @server.tool()
    async def wechat_ui_action(
        action: str,
        x: int | None = None,
        y: int | None = None,
        keys: list[str] | None = None,
        text: str | None = None,
        clicks: int = 3,
    ) -> dict[str, Any]:
        """Low-level Computer Use fallback action (click, double_click, scroll, hotkey, paste)."""
        return await _call(engine.ui_action(action, x=x, y=y, keys=keys, text=text, clicks=clicks))

    if use_v2:
        mcp_app = server.streamable_http_app(
            streamable_http_path="/mcp",
            stateless_http=True,
            transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        )
    else:
        mcp_app = server.streamable_http_app()
    return server, mcp_app


_mcp_server, _mcp_app = _build_mcp()


@asynccontextmanager
async def lifespan(_: FastAPI):
    async with AsyncExitStack() as stack:
        await engine.start()
        if _mcp_server is not None and hasattr(_mcp_server, "session_manager"):
            await stack.enter_async_context(_mcp_server.session_manager.run())
        try:
            yield
        finally:
            await engine.stop()


app = FastAPI(title="Wexel", version=__version__, lifespan=lifespan)


@app.middleware("http")
async def auth_middleware(request: Request, call_next):
    if request.url.path != "/health" and settings.api_token:
        token = _extract_bearer(request.headers.get("authorization")) or request.query_params.get("token")
        if not _token_valid(token):
            return JSONResponse(status_code=401, content={"error": "unauthorized"})
    return await call_next(request)


@app.exception_handler(GuardError)
async def guard_error_handler(_: Request, exc: GuardError):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.code, "message": exc.message})


class SendTextRequest(BaseModel):
    target: str
    text: str
    dry_run: bool = False


class SendImageBase64Request(BaseModel):
    target: str
    image_base64: str
    dry_run: bool = False


class UIActionRequest(BaseModel):
    action: str
    x: int | None = None
    y: int | None = None
    keys: list[str] | None = None
    text: str | None = None
    clicks: int = 3


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "version": __version__}


@app.get("/v1/status")
async def status() -> dict[str, Any]:
    return await engine.get_status()


@app.get("/v1/screenshot")
async def screenshot(
    x: int | None = None,
    y: int | None = None,
    w: int | None = None,
    h: int | None = None,
) -> Response:
    region = Rect(x, y, w, h) if None not in (x, y, w, h) else None
    png = await engine.capture_png(region)
    return Response(content=png, media_type="image/png")


@app.get("/v1/qr")
async def qr() -> Response:
    png = await engine.capture_qr_png()
    return Response(content=png, media_type="image/png")


@app.get("/v1/ocr")
async def ocr(
    x: int | None = None,
    y: int | None = None,
    w: int | None = None,
    h: int | None = None,
) -> dict[str, Any]:
    region = Rect(x, y, w, h) if None not in (x, y, w, h) else None
    return {"boxes": await engine.ocr_screen(region)}


@app.get("/v1/chats")
async def chats() -> dict[str, Any]:
    return {"chats": await engine.list_chats()}


@app.get("/v1/messages")
async def messages(target: str | None = None, limit: int = 20) -> dict[str, Any]:
    return await engine.read_messages(target=target, limit=limit)


@app.get("/v1/media/{target}/{local_id}")
async def get_media(
    target: str,
    local_id: int,
    wait: float = 2.5,
    fetch_gui: bool = False,
) -> Response:
    mime, data, variant = await engine.get_media(target=target, local_id=local_id, wait=wait, fetch_gui=fetch_gui)
    return Response(content=data, media_type=mime, headers={"X-Wexel-Media-Variant": variant})


@app.post("/v1/send")
async def send_text(body: SendTextRequest) -> dict[str, Any]:
    return await engine.send_text(target=body.target, text=body.text, dry_run=body.dry_run)


@app.post("/v1/send-image")
async def send_image_multipart(
    target: str = Form(...),
    dry_run: bool = Form(False),
    file: UploadFile = File(...),
) -> dict[str, Any]:
    data = await file.read()
    return await engine.send_image(target=target, png_bytes=data, dry_run=dry_run)


@app.post("/v1/send-image-base64")
async def send_image_b64(body: SendImageBase64Request) -> dict[str, Any]:
    try:
        data = base64.b64decode(body.image_base64, validate=True)
    except Exception as exc:
        raise GuardError("invalid_base64", f"Invalid base64 image payload: {exc}", 400) from exc
    return await engine.send_image(target=body.target, png_bytes=data, dry_run=body.dry_run)


@app.post("/v1/action")
async def ui_action(body: UIActionRequest) -> dict[str, Any]:
    return await engine.ui_action(
        body.action,
        x=body.x,
        y=body.y,
        keys=body.keys,
        text=body.text,
        clicks=body.clicks,
    )


@app.get("/v1/events/recent")
async def recent_events(limit: int = 20) -> dict[str, Any]:
    return {"events": engine.recent_events(limit=limit)}


@app.websocket("/v1/events")
async def events_ws(ws: WebSocket) -> None:
    token = _extract_bearer(ws.headers.get("authorization")) or ws.query_params.get("token")
    if not _token_valid(token):
        await ws.close(code=1008)
        return
    await ws.accept()
    queue = engine.subscribe()
    try:
        while True:
            event = await queue.get()
            await ws.send_json(event)
    except WebSocketDisconnect:
        pass
    finally:
        engine.unsubscribe(queue)


# Mount MCP sub-app last so its internal '/mcp' route resolves cleanly without redirect
if _mcp_app is not None:
    app.mount("/", _mcp_app)
