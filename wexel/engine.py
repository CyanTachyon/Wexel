from __future__ import annotations

import asyncio
import io
import logging
import time
from collections import deque
from typing import Any, Callable

import httpx
from PIL import Image

from wexel.config import Settings
from wexel.db import WeChatDBReader
from wexel.guard import GuardError, SendGuard, titles_match
from wexel.vision import (
    LayoutRegions,
    MessageDeduplicator,
    OCRBox,
    VisionEngine,
    classify_ui_state,
    compute_layout,
    detect_unread_dots,
    find_auto_login_button,
    find_search_dropdown_match,
    parse_header_title,
    parse_messages,
    parse_sidebar_chats,
    region_changed,
)
from wexel.x11 import Rect, WindowInfo, X11Controller

logger = logging.getLogger("wexel.engine")


def _img_to_png(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class WexelEngine:
    """Single-lock orchestrator coordinating X11 automation, OCR, guardrails, and event fanout."""

    def __init__(
        self,
        settings: Settings,
        *,
        x11: X11Controller | None = None,
        vision: VisionEngine | None = None,
        guard: SendGuard | None = None,
        db: WeChatDBReader | None = None,
    ) -> None:
        self.settings = settings
        self.x11 = x11 or X11Controller(
            display=settings.display,
            screen_width=settings.screen_width,
            screen_height=settings.screen_height,
        )
        self.vision = vision or VisionEngine(min_score=settings.ocr_min_score)
        self.guard = guard or SendGuard(
            allowlist=settings.allowed_targets,
            allow_all_unsafe=settings.allow_all_unsafe,
            rate_limit_per_min=settings.rate_limit_per_min,
        )
        self.db = db or WeChatDBReader(data_dir=settings.data_dir)
        self._lock = asyncio.Lock()
        self._dedup = MessageDeduplicator()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=50)
        self._monitor_task: asyncio.Task[None] | None = None
        self._stop_event = asyncio.Event()
        self._last_ui_state: str = "starting"
        self._last_small_win_hash: int | None = None
        self._last_small_win_state: str = "login_qr"
        self._last_small_win_boxes: list[OCRBox] = []
        self._last_idle_sidebar_hash: int | None = None
        self._last_active_pane_hash: int | None = None
        self._last_auto_login_ts: float = 0.0
        self._http: httpx.AsyncClient | None = None

    async def start(self) -> None:
        self._stop_event.clear()
        self._http = httpx.AsyncClient(timeout=8.0)
        self._monitor_task = asyncio.create_task(self._monitor_loop(), name="wexel-monitor")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._monitor_task:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass
            self._monitor_task = None
        if self._http:
            await self._http.aclose()
            self._http = None

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def recent_events(self, limit: int = 20) -> list[dict[str, Any]]:
        if limit <= 0:
            return []
        return list(self._recent_events)[-limit:]

    async def _emit(self, event_type: str, payload: dict[str, Any]) -> None:
        event = {**payload, "type": event_type, "ts": time.time()}
        self._recent_events.append(event)
        logger.info("Event [%s]: %s", event_type, payload)
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(event)

        if self.settings.webhook_url and self._http:
            try:
                await self._http.post(self.settings.webhook_url, json=event)
            except Exception as exc:
                logger.warning("Webhook delivery failed: %s", exc)

    def _layout_for(self, win: WindowInfo) -> LayoutRegions:
        return compute_layout(
            win.rect,
            topbar_h=self.settings.layout_topbar_h,
            nav_w=self.settings.layout_nav_w,
            sidebar_w=self.settings.layout_sidebar_w,
            header_h=self.settings.layout_header_h,
            input_h=self.settings.layout_input_h,
        )

    def _inspect_state_sync(self) -> tuple[str, WindowInfo | None, list[OCRBox]]:
        win = self.x11.pick_primary_window()
        if win is None:
            return "starting", None, []
        if win.rect.width >= 560 and win.rect.height >= 480:
            self._last_small_win_hash = None
            return "main", win, []
        img = self.x11.capture(win.rect)
        img_hash = hash(img.tobytes())
        if img_hash == self._last_small_win_hash:
            return self._last_small_win_state, win, self._last_small_win_boxes
        boxes = self.vision.ocr(img)
        state = classify_ui_state(win.rect, boxes)
        self._last_small_win_hash = img_hash
        self._last_small_win_state = state
        self._last_small_win_boxes = boxes
        return state, win, boxes

    def _require_main_window_sync(self) -> tuple[WindowInfo, LayoutRegions]:
        state, win, _ = self._inspect_state_sync()
        if state != "main" or win is None:
            raise GuardError(
                "not_logged_in",
                f"WeChat is not in main chat state (current state: {state}). "
                "Open noVNC (:6080) or fetch /v1/qr to log in first.",
                503,
            )
        win = self.x11.focus_window(win, maximize_if_main=True)
        return win, self._layout_for(win)

    def _read_header_sync(self, layout: LayoutRegions) -> str:
        header_img = self.x11.capture(layout.header)
        boxes = self.vision.ocr(header_img)
        return parse_header_title(boxes, layout.header.width)

    def _open_chat_sync(self, target: str) -> tuple[WindowInfo, LayoutRegions, str]:
        win, layout = self._require_main_window_sync()
        current_title = self._read_header_sync(layout)
        if titles_match(target, current_title):
            return win, layout, current_title

        # Fast path: if target is already visible in the sidebar, click it directly
        sidebar_img = self.x11.capture(layout.sidebar)
        sidebar_chats = parse_sidebar_chats(self.vision.ocr(sidebar_img), layout.sidebar.width)
        for chat in sidebar_chats:
            if titles_match(target, chat["title"]):
                self.x11.click(layout.sidebar.x + layout.sidebar.width // 2, layout.sidebar.y + chat["row_y"])
                time.sleep(0.3)
                actual_title = self._read_header_sync(layout)
                if titles_match(target, actual_title):
                    return win, layout, actual_title
                break

        # Search path: click search box directly (never press Escape — WeChat 4.1 maps it to logout!)
        sb = layout.search_box
        self.x11.click(sb.x + sb.width // 2, sb.y + sb.height // 2)
        time.sleep(0.15)
        self.x11.hotkey("ctrl+a", "BackSpace")
        time.sleep(0.08)
        self.x11.paste_text(target)
        time.sleep(0.75)

        dd = layout.search_dropdown
        dd_img = self.x11.capture(dd)
        match = find_search_dropdown_match(self.vision.ocr(dd_img), target, titles_match)
        if match is not None:
            self.x11.click(dd.x + match.cx, dd.y + match.cy)
            time.sleep(0.35)
        else:
            # Dismiss dropdown cleanly by clicking the chat header area
            self.x11.click(layout.header.x + 80, layout.header.y + layout.header.height // 2)
            time.sleep(0.15)

        actual_title = self._read_header_sync(layout)
        return win, layout, actual_title

    def _use_db_read(self) -> bool:
        mode = self.settings.read_backend.lower()
        if mode == "ocr":
            return False
        try:
            return self.db.ensure_ready()
        except Exception as exc:
            logger.debug("DB backend unavailable, falling back to OCR: %s", exc)
            return False

    def _wait_for_region_change(
        self,
        region: Rect,
        baseline_img: Image.Image,
        *,
        ignore_green_caret: bool = False,
        timeout: float = 0.9,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if region_changed(
                baseline_img,
                self.x11.capture(region),
                ignore_green_caret=ignore_green_caret,
            ):
                return True
            time.sleep(0.08)
        return False

    def _confirm_delivery_sync(
        self,
        chat_id: str | None,
        baseline_marker: tuple[int, int],
        layout: LayoutRegions,
        baseline_pane_img: Image.Image,
        timeout: float = 3.0,
    ) -> bool:
        deadline = time.monotonic() + timeout
        while True:
            if chat_id is not None:
                try:
                    if self.db.latest_outgoing_marker(chat_id) > baseline_marker:
                        return True
                except Exception as exc:
                    logger.debug("DB delivery verify skipped: %s", exc)
            else:
                if region_changed(baseline_pane_img, self.x11.capture(layout.messages), min_pixels=15):
                    return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.18)

    def _deliver_sync(
        self,
        target: str,
        paste_fn: Callable[[], None],
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        self.guard.check_target(target)
        self.guard.check_rate_limit()
        gui_target = target
        chat_id: str | None = None
        if self._use_db_read():
            resolved = self.db.resolve_chat(target)
            if resolved is not None:
                chat_id, gui_target = resolved
        win, layout, actual_title = self._open_chat_sync(gui_target)
        self.guard.verify_header(gui_target, actual_title)

        # Click inside the upper text area of the input box (above the bottom toolbar icons)
        input_cx = layout.input_box.x + layout.input_box.width // 2
        input_cy = layout.input_box.y + min(48, layout.input_box.height // 3)
        if dry_run:
            self.x11.click(input_cx, input_cy)
            return {
                "ok": True,
                "target": target,
                "resolved_target": gui_target,
                "verified_header": actual_title,
                "dry_run": True,
                "verified": False,
                "attempts": 0,
            }

        baseline_marker = self.db.latest_outgoing_marker(chat_id) if chat_id else (0, 0)
        baseline_pane_img = self.x11.capture(layout.messages)
        max_attempts = 2

        for attempt in range(1, max_attempts + 1):
            # Always re-focus WeChat window & click input box cleanly before pasting
            self.x11.focus_window(win, maximize_if_main=False)
            self.x11.click(input_cx, input_cy)
            time.sleep(0.12)
            # Clear any partial leftover draft from a prior failed attempt
            if attempt > 1:
                self.x11.hotkey("ctrl+a", "BackSpace")
                time.sleep(0.08)

            before_input_img = self.x11.capture(layout.input_box)
            pasted = False
            for paste_try in range(2):
                if paste_try > 0:
                    self.x11.focus_window(win, maximize_if_main=False)
                    self.x11.click(input_cx, input_cy)
                    time.sleep(0.12)
                paste_fn()
                if self._wait_for_region_change(
                    layout.input_box,
                    before_input_img,
                    ignore_green_caret=True,
                    timeout=0.9,
                ):
                    pasted = True
                    break
                logger.warning(
                    "Paste did not change input box (attempt %d.%d for %s); retrying",
                    attempt,
                    paste_try + 1,
                    gui_target,
                )

            if not pasted:
                continue

            time.sleep(0.12)
            self.x11.hotkey("Return")

            if self._confirm_delivery_sync(chat_id, baseline_marker, layout, baseline_pane_img):
                self.guard.record_send()
                return {
                    "ok": True,
                    "target": target,
                    "resolved_target": gui_target,
                    "verified_header": actual_title,
                    "dry_run": False,
                    "verified": True,
                    "attempts": attempt,
                }
            logger.warning("Delivery not yet verified on attempt %d for %s", attempt, gui_target)

        raise GuardError(
            "delivery_unverified",
            f"WeChat did not confirm message delivery to '{gui_target}' after {max_attempts} attempts.",
            502,
        )

    # --- Public async API (shared by REST and MCP) ---

    async def get_status(self) -> dict[str, Any]:
        async with self._lock:
            state, win, _ = await asyncio.to_thread(self._inspect_state_sync)
        db_active = state == "main" and await asyncio.to_thread(self._use_db_read)
        self._last_ui_state = state
        return {
            "ui_state": state,
            "read_backend": "db" if db_active else "ocr",
            "read_backend_config": self.settings.read_backend,
            "account": self.db.self_wxid if db_active else None,
            "window": (
                {
                    "id": win.window_id,
                    "x": win.rect.x,
                    "y": win.rect.y,
                    "width": win.rect.width,
                    "height": win.rect.height,
                    "title": win.title,
                    "wm_class": win.wm_class,
                }
                if win
                else None
            ),
            "allowlist": list(self.guard.allowlist),
            "allow_all_unsafe": self.guard.allow_all_unsafe,
            "rate_limit_per_min": self.settings.rate_limit_per_min,
            "poll_interval": self.settings.poll_interval,
            "monitor_running": self._monitor_task is not None and not self._monitor_task.done(),
        }

    async def capture_png(self, region: Rect | None = None) -> bytes:
        async with self._lock:
            img = await asyncio.to_thread(self.x11.capture, region)
        return _img_to_png(img)

    async def capture_qr_png(self) -> bytes:
        async with self._lock:
            def _do() -> Image.Image:
                win = self.x11.pick_primary_window()
                if win and win.rect.width < 560:
                    return self.x11.capture(win.rect)
                return self.x11.capture(None)

            img = await asyncio.to_thread(_do)
        return _img_to_png(img)

    async def ocr_screen(self, region: Rect | None = None) -> list[dict[str, Any]]:
        async with self._lock:
            def _do() -> list[OCRBox]:
                img = self.x11.capture(region)
                return self.vision.ocr(img)

            boxes = await asyncio.to_thread(_do)
        return [
            {
                "text": b.text,
                "bbox": [b.x1, b.y1, b.x2, b.y2],
                "center": [b.cx, b.cy],
                "score": round(b.score, 3),
            }
            for b in boxes
        ]

    async def list_chats(self) -> list[dict[str, Any]]:
        if await asyncio.to_thread(self._use_db_read):
            try:
                return await asyncio.to_thread(self.db.list_chats)
            except Exception as exc:
                logger.warning("DB list_chats failed, falling back to OCR: %s", exc)
                if self.settings.read_backend.lower() == "db":
                    raise
        async with self._lock:
            def _do() -> list[dict[str, Any]]:
                _, layout = self._require_main_window_sync()
                sidebar_img = self.x11.capture(layout.sidebar)
                boxes = self.vision.ocr(sidebar_img)
                dots = detect_unread_dots(sidebar_img)
                chats = parse_sidebar_chats(boxes, layout.sidebar.width)
                for chat in chats:
                    chat["unread"] = any(abs(d.y - chat["row_y"]) < 36 for d in dots)
                return chats

            return await asyncio.to_thread(_do)

    async def read_messages(self, target: str | None = None, limit: int = 20) -> dict[str, Any]:
        if await asyncio.to_thread(self._use_db_read):
            try:
                resolved_target = target
                if not resolved_target:
                    # Determine currently active chat from GUI header without switching chats
                    async with self._lock:
                        def _active_header() -> str:
                            _, layout = self._require_main_window_sync()
                            return self._read_header_sync(layout)

                        resolved_target = await asyncio.to_thread(_active_header)
                if resolved_target:
                    return await asyncio.to_thread(self.db.read_messages, resolved_target, limit)
            except LookupError:
                if self.settings.read_backend.lower() == "db":
                    raise GuardError("chat_not_found", f"Chat '{target}' not found in local database.", 404)
            except Exception as exc:
                logger.warning("DB read_messages failed, falling back to OCR: %s", exc)
                if self.settings.read_backend.lower() == "db":
                    raise

        async with self._lock:
            def _do() -> dict[str, Any]:
                if target:
                    _, layout, header = self._open_chat_sync(target)
                else:
                    _, layout = self._require_main_window_sync()
                    header = self._read_header_sync(layout)
                pane_img = self.x11.capture(layout.messages)
                boxes = self.vision.ocr(pane_img)
                msgs = parse_messages(boxes, layout.messages.width)[-limit:]
                return {
                    "chat": header,
                    "source": "ocr",
                    "messages": [{"side": m.side, "text": m.text} for m in msgs],
                }

            return await asyncio.to_thread(_do)

    async def get_media(
        self,
        target: str,
        local_id: int,
        *,
        wait: float = 2.5,
        fetch_gui: bool = False,
    ) -> tuple[str, bytes, str]:
        if not await asyncio.to_thread(self._use_db_read):
            raise GuardError("db_unavailable", "Image media retrieval requires active SQLCipher DB backend.", 503)

        deadline = time.monotonic() + max(0.0, min(wait, 15.0))
        while True:
            res = await asyncio.to_thread(self.db.get_image_media, target, local_id)
            if res is not None:
                return res
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.3)

        if fetch_gui:
            resolved = await asyncio.to_thread(self.db.resolve_chat, target)
            gui_target = resolved[1] if resolved is not None else target
            async with self._lock:
                await asyncio.to_thread(self._open_chat_sync, gui_target)
            for _ in range(10):
                await asyncio.sleep(0.35)
                res = await asyncio.to_thread(self.db.get_image_media, target, local_id)
                if res is not None:
                    return res

        raise GuardError(
            "media_not_found",
            f"Image media for ({target}, local_id={local_id}) is not yet downloaded locally. "
            "Retry with fetch_gui=true to open the chat and trigger download.",
            404,
        )

    async def send_text(self, target: str, text: str, *, dry_run: bool = False) -> dict[str, Any]:
        if not text.strip():
            raise GuardError("empty_message", "Message text cannot be empty.", 400)
        async with self._lock:
            return await asyncio.to_thread(
                self._deliver_sync,
                target,
                lambda: self.x11.paste_text(text),
                dry_run=dry_run,
            )

    async def send_image(self, target: str, png_bytes: bytes, *, dry_run: bool = False) -> dict[str, Any]:
        if not png_bytes:
            raise GuardError("empty_image", "Image bytes cannot be empty.", 400)
        async with self._lock:
            return await asyncio.to_thread(
                self._deliver_sync,
                target,
                lambda: self.x11.paste_image(png_bytes),
                dry_run=dry_run,
            )

    async def ui_action(
        self,
        action: str,
        *,
        x: int | None = None,
        y: int | None = None,
        keys: list[str] | None = None,
        text: str | None = None,
        clicks: int = 3,
    ) -> dict[str, Any]:
        """Low-level Computer Use rescue primitive for vision agents."""
        async with self._lock:
            def _do() -> dict[str, Any]:
                if action == "click":
                    if x is None or y is None:
                        raise GuardError("invalid_args", "click requires x and y", 400)
                    self.x11.click(x, y)
                elif action == "double_click":
                    if x is None or y is None:
                        raise GuardError("invalid_args", "double_click requires x and y", 400)
                    self.x11.click(x, y, double=True)
                elif action == "scroll":
                    if x is None or y is None:
                        raise GuardError("invalid_args", "scroll requires x and y", 400)
                    self.x11.scroll(x, y, clicks)
                elif action == "hotkey":
                    if not keys:
                        raise GuardError("invalid_args", "hotkey requires non-empty keys list", 400)
                    self.x11.hotkey(*keys)
                elif action == "paste":
                    if text is None:
                        raise GuardError("invalid_args", "paste requires text", 400)
                    self.x11.paste_text(text)
                else:
                    raise GuardError("unknown_action", f"Unsupported action: {action}", 400)
                return {"ok": True, "action": action}

            return await asyncio.to_thread(_do)

    # --- Background unread & state monitor ---

    def _scan_active_chat_sync(self, layout: LayoutRegions) -> list[tuple[str, dict[str, Any]]]:
        """Inspect currently active chat pane when its pixels change (catches messages without red dots)."""
        pane_img = self.x11.capture(layout.messages)
        pane_hash = hash(pane_img.tobytes())
        if pane_hash == self._last_active_pane_hash:
            return []
        self._last_active_pane_hash = pane_hash
        header = self._read_header_sync(layout)
        if not header:
            return []
        boxes = self.vision.ocr(pane_img)
        msgs = parse_messages(boxes, layout.messages.width)
        new_texts = self._dedup.diff_new_incoming(header, msgs)
        return [("message_received", {"chat": header, "text": t}) for t in new_texts]

    async def _poll_once(self) -> None:
        if self._lock.locked():
            return
        events_to_emit: list[tuple[str, dict[str, Any]]] = []
        async with self._lock:
            def _scan() -> list[tuple[str, dict[str, Any]]]:
                emitted: list[tuple[str, dict[str, Any]]] = []
                state, win, boxes = self._inspect_state_sync()
                if state != self._last_ui_state:
                    emitted.append(("state_changed", {"from": self._last_ui_state, "to": state}))
                    self._last_ui_state = state
                if state != "main" or win is None:
                    if win is not None and self.settings.auto_click_login:
                        btn = find_auto_login_button(state, boxes)
                        if btn is not None:
                            kind, box = btn
                            cooldown = 120.0 if kind == "login" else 30.0
                            now = time.monotonic()
                            if (now - self._last_auto_login_ts) >= cooldown:
                                self._last_auto_login_ts = now
                                self._last_small_win_hash = None
                                self.x11.click(win.rect.x + box.cx, win.rect.y + box.cy)
                                logger.info("Auto-clicked %s button on WeChat login screen", kind)
                    return emitted

                # Prefer lock-free SQLCipher WAL polling when available (0 focus stealing, exact UTF-8)
                if self._use_db_read():
                    try:
                        for msg in self.db.poll_new_incoming():
                            emitted.append(("message_received", msg))
                        return emitted
                    except Exception as exc:
                        logger.warning("DB poll failed, falling back to OCR scan: %s", exc)
                        if self.settings.read_backend.lower() == "db":
                            return emitted

                layout = self._layout_for(win)
                # 1. Check active chat pane for new incoming messages (WeChat shows no red dot on active chat)
                emitted.extend(self._scan_active_chat_sync(layout))

                # 2. Check sidebar for unread red dots on background chats
                sidebar_img = self.x11.capture(layout.sidebar)
                sidebar_hash = hash(sidebar_img.tobytes())
                if sidebar_hash == self._last_idle_sidebar_hash:
                    return emitted
                dots = detect_unread_dots(sidebar_img)
                if not dots:
                    self._last_idle_sidebar_hash = sidebar_hash
                    return emitted
                self._last_idle_sidebar_hash = None

                win = self.x11.focus_window(win, maximize_if_main=True)
                layout = self._layout_for(win)
                for dot in dots[:5]:
                    click_x = layout.sidebar.x + min(layout.sidebar.width - 30, max(90, dot.x + 60))
                    click_y = layout.sidebar.y + dot.y + 18
                    self.x11.click(click_x, click_y)
                    time.sleep(0.3)
                    self._last_active_pane_hash = None
                    emitted.extend(self._scan_active_chat_sync(layout))
                return emitted

            events_to_emit = await asyncio.to_thread(_scan)

        for event_type, payload in events_to_emit:
            await self._emit(event_type, payload)

    async def _monitor_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self._poll_once()
            except Exception as exc:
                logger.exception("Monitor poll error: %s", exc)
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.settings.poll_interval)
            except asyncio.TimeoutError:
                pass
