from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

import numpy as np
from PIL import Image

from wexel.x11 import Rect


@dataclass(frozen=True)
class OCRBox:
    text: str
    x1: int
    y1: int
    x2: int
    y2: int
    score: float

    @property
    def cx(self) -> int:
        return (self.x1 + self.x2) // 2

    @property
    def cy(self) -> int:
        return (self.y1 + self.y2) // 2

    @property
    def width(self) -> int:
        return max(0, self.x2 - self.x1)

    @property
    def height(self) -> int:
        return max(0, self.y2 - self.y1)


@dataclass(frozen=True)
class LayoutRegions:
    window: Rect
    sidebar: Rect
    header: Rect
    messages: Rect
    input_box: Rect
    search_box: Rect
    search_dropdown: Rect


@dataclass(frozen=True)
class ChatMessage:
    side: str  # "incoming" | "outgoing"
    text: str
    y1: int
    y2: int


@dataclass(frozen=True)
class UnreadDot:
    x: int  # coordinate relative to sidebar image
    y: int
    width: int
    height: int


_TIMESTAMP_RE = re.compile(
    r"^("
    r"\d{1,2}:\d{2}"
    r"|(昨天|前天|星期[一二三四五六日天]|周[一二三四五六日天]|Yesterday|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\s*\d{0,2}:?\d{0,2}"
    r"|\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?(\s+\d{1,2}:\d{2})?"
    r"|\d{1,2}月\d{1,2}日(\s+\d{1,2}:\d{2})?"
    r")$"
)

_LOGIN_CONFIRM_KEYWORDS = (
    "需在手机上完成登录",
    "请在手机上确认",
    "进入微信",
    "手机上确认登录",
    "Confirm on phone",
)
_LOGIN_QR_KEYWORDS = ("扫码登录", "扫描二维码", "Scan to log in")
_LOGIN_SAVED_KEYWORDS = ("切换账号", "Switch Account")

_SEARCH_VALID_SECTIONS = ("联系人", "群聊", "功能", "最近聊天", "Contacts", "Group Chats", "Features")
_SEARCH_IGNORED_SECTIONS = ("搜索网络结果", "网络搜索", "更多", "聊天记录", "Search Web", "Chat History")


def compute_layout(
    win: Rect,
    *,
    topbar_h: int = 33,
    nav_w: int = 61,
    sidebar_w: int = 240,
    header_h: int = 80,
    input_h: int = 141,
) -> LayoutRegions:
    chat_x = win.x + nav_w + sidebar_w
    chat_w = max(200, win.width - nav_w - sidebar_w)
    msg_h = max(120, win.height - header_h - input_h)
    header_bar_h = max(32, header_h - topbar_h)
    return LayoutRegions(
        window=win,
        sidebar=Rect(win.x + nav_w, win.y + header_h, sidebar_w, max(100, win.height - header_h)),
        header=Rect(chat_x, win.y + topbar_h, chat_w, header_bar_h),
        messages=Rect(chat_x, win.y + header_h, chat_w, msg_h),
        input_box=Rect(chat_x, win.y + win.height - input_h, chat_w, input_h),
        search_box=Rect(win.x + nav_w + 12, win.y + topbar_h + 10, max(80, sidebar_w - 62), 28),
        search_dropdown=Rect(
            win.x + nav_w,
            win.y + header_h,
            min(340, win.width - nav_w),
            min(500, max(200, win.height - header_h - 40)),
        ),
    )


def find_search_dropdown_match(
    dropdown_boxes: list[OCRBox],
    target: str,
    matcher: Callable[[str, str], bool],
) -> OCRBox | None:
    """Find a matching chat item inside valid sections (联系人/群聊/功能) of WeChat 4.1 search dropdown.

    Explicitly ignores web search suggestions ('搜索网络结果'), '更多', and '聊天记录'.
    """
    section: str | None = None
    for box in sorted(dropdown_boxes, key=lambda b: (b.y1, b.x1)):
        text = box.text.strip()
        if not text:
            continue
        if box.x1 < 56:
            if any(text.startswith(s) for s in _SEARCH_VALID_SECTIONS):
                section = "valid"
                continue
            if any(text.startswith(s) for s in _SEARCH_IGNORED_SECTIONS):
                section = "ignored"
                continue
        if section == "valid" and box.x1 >= 52 and matcher(target, text):
            return box
    return None


def classify_ui_state(win: Rect | None, ocr_boxes: list[OCRBox]) -> str:
    if win is None:
        return "starting"
    if win.width >= 560 and win.height >= 480:
        return "main"
    joined = " ".join(b.text for b in ocr_boxes)
    if any(k in joined for k in _LOGIN_CONFIRM_KEYWORDS):
        return "login_confirm"
    if any(k in joined for k in _LOGIN_SAVED_KEYWORDS):
        return "login_saved"
    if any(k in joined for k in _LOGIN_QR_KEYWORDS):
        return "login_qr"
    return "login_qr" if win.width <= 460 and win.height <= 560 else "unknown"


def find_auto_login_button(state: str, ocr_boxes: list[OCRBox]) -> tuple[str, OCRBox] | None:
    """Locate an auto-clickable button on login screens (saved-account Login or expired-QR Refresh)."""
    if state == "login_saved":
        for box in ocr_boxes:
            if box.text.strip() in ("登录", "进入微信", "Log in", "Log In"):
                return ("login", box)
    elif state == "login_qr":
        joined = " ".join(b.text for b in ocr_boxes)
        if any(k in joined for k in ("已失效", "已过期", "expired", "Expired")):
            for box in ocr_boxes:
                if any(k in box.text for k in ("刷新", "重新加载", "Refresh", "Reload")):
                    return ("refresh_qr", box)
    return None


def region_changed(
    before: Image.Image,
    after: Image.Image,
    *,
    ignore_green_caret: bool = False,
    min_pixels: int = 10,
) -> bool:
    """Return True if at least min_pixels meaningfully changed between two same-size crops.

    When ignore_green_caret=True, ignores WeChat's blinking green text cursor (#07C160)
    unless a large block (>= 80px, e.g. a green image) changed.
    """
    a = np.asarray(before.convert("RGB"), dtype=np.int16)
    b = np.asarray(after.convert("RGB"), dtype=np.int16)
    if a.shape != b.shape:
        return True
    diff = np.abs(a - b).max(axis=2) > 12
    total_changed = int(diff.sum())
    if total_changed < min_pixels:
        return False
    if not ignore_green_caret or total_changed >= 80:
        return True

    def _is_green_caret(arr: np.ndarray) -> np.ndarray:
        r, g, bl = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
        return (g > 130) & ((g - r) > 70) & (bl < 160)

    non_caret = diff & ~(_is_green_caret(a) | _is_green_caret(b))
    return int(non_caret.sum()) >= min_pixels


def detect_unread_dots(sidebar_img: Image.Image) -> list[UnreadDot]:
    """Detect WeChat unread red notification badges (#FA5151) in the sidebar.

    Restricts detection to compact badge-sized red clusters in the avatar/badge
    zone so colorful avatars or chat previews don't trigger false positives.
    """
    arr = np.asarray(sidebar_img.convert("RGB"), dtype=np.int16)
    h, w, _ = arr.shape
    if h == 0 or w == 0:
        return []

    r, g, b = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
    # WeChat badge red is ~RGB(250, 81, 81) / #FA5151
    mask = (r >= 215) & (g >= 30) & (g <= 125) & (b >= 30) & (b <= 125) & ((r - g) >= 120) & ((r - b) >= 120)

    # Badges appear near the top-right corner of the avatar (left ~35% of sidebar)
    # or on the right side for muted badges; restrict x to avoid wide banner noise.
    max_badge_x = min(w, max(95, int(w * 0.42)))
    sub_mask = mask[:, :max_badge_x]
    if not np.any(sub_mask):
        return []

    # Connected-component flood-fill on downsampled/exact mask using pure numpy/BFS
    ys, xs = np.nonzero(sub_mask)
    visited = np.zeros(sub_mask.shape, dtype=bool)
    dots: list[UnreadDot] = []
    sh, sw = sub_mask.shape

    for start_y, start_x in zip(ys.tolist(), xs.tolist()):
        if visited[start_y, start_x]:
            continue
        q: deque[tuple[int, int]] = deque([(start_y, start_x)])
        visited[start_y, start_x] = True
        min_x = max_x = start_x
        min_y = max_y = start_y
        count = 0
        while q:
            cy, cx = q.popleft()
            count += 1
            if cx < min_x:
                min_x = cx
            if cx > max_x:
                max_x = cx
            if cy < min_y:
                min_y = cy
            if cy > max_y:
                max_y = cy
            for ny, nx in ((cy - 1, cx), (cy + 1, cx), (cy, cx - 1), (cy, cx + 1)):
                if 0 <= ny < sh and 0 <= nx < sw and sub_mask[ny, nx] and not visited[ny, nx]:
                    visited[ny, nx] = True
                    q.append((ny, nx))

        bw = max_x - min_x + 1
        bh = max_y - min_y + 1
        # Small unread dot (~8x8) to numbered pill (~32x20); note numbered pills have white digits inside
        if 6 <= bw <= 38 and 6 <= bh <= 26 and count >= 18:
            dots.append(UnreadDot(x=(min_x + max_x) // 2, y=(min_y + max_y) // 2, width=bw, height=bh))

    dots.sort(key=lambda d: d.y)
    # Merge dots belonging to the same chat row (within 32px vertically)
    merged: list[UnreadDot] = []
    for dot in dots:
        if merged and abs(dot.y - merged[-1].y) < 32:
            continue
        merged.append(dot)
    return merged


def parse_header_title(header_boxes: list[OCRBox], header_width: int) -> str:
    """Extract the active chat title from OCR boxes in the top chat header bar."""
    if not header_boxes:
        return ""
    # Chat title sits on the left/upper-left portion of the chat header, excluding right-side icons
    candidates = [b for b in header_boxes if b.x1 < header_width * 0.72 and b.text.strip()]
    if not candidates:
        candidates = [b for b in header_boxes if b.text.strip()]
    candidates.sort(key=lambda b: (b.y1 // 18, b.x1))
    first_y = candidates[0].cy
    same_line = [b for b in candidates if abs(b.cy - first_y) <= 18]
    same_line.sort(key=lambda b: b.x1)
    return " ".join(b.text.strip() for b in same_line).strip()


def parse_messages(ocr_boxes: list[OCRBox], pane_width: int) -> list[ChatMessage]:
    """Group OCR boxes in the message pane into ordered incoming/outgoing chat bubbles."""
    if not ocr_boxes or pane_width <= 0:
        return []

    filtered: list[tuple[str, OCRBox]] = []
    for box in sorted(ocr_boxes, key=lambda b: (b.y1, b.x1)):
        text = box.text.strip()
        if not text:
            continue
        # Ignore centered timestamps
        center_dist = abs(box.cx - pane_width / 2)
        if center_dist < pane_width * 0.14 and _TIMESTAMP_RE.match(text):
            continue
        # Classify side by horizontal position in the message pane
        if box.x1 > pane_width * 0.28 and box.x2 > pane_width * 0.65:
            side = "outgoing"
        elif box.x1 < pane_width * 0.35:
            side = "incoming"
        else:
            side = "outgoing" if box.cx > pane_width * 0.55 else "incoming"
        filtered.append((side, box))

    if not filtered:
        return []

    grouped: list[dict[str, Any]] = []
    for side, box in filtered:
        if grouped:
            prev = grouped[-1]
            vertical_gap = box.y1 - prev["y2"]
            # Multi-line lines inside a single bubble are closely spaced vertically
            if prev["side"] == side and -10 <= vertical_gap <= 22:
                prev["lines"].append(box.text.strip())
                prev["y2"] = max(prev["y2"], box.y2)
                continue
        grouped.append({"side": side, "lines": [box.text.strip()], "y1": box.y1, "y2": box.y2})

    return [
        ChatMessage(side=g["side"], text="\n".join(g["lines"]), y1=g["y1"], y2=g["y2"])
        for g in grouped
    ]


def parse_sidebar_chats(sidebar_boxes: list[OCRBox], sidebar_width: int) -> list[dict[str, Any]]:
    """Extract visible chat titles & click y-coordinates from sidebar OCR boxes."""
    if not sidebar_boxes:
        return []
    # Chat titles are left-aligned after avatar (~x in [55..sidebar_width*0.75])
    rows: list[list[OCRBox]] = []
    for box in sorted(sidebar_boxes, key=lambda b: (b.y1, b.x1)):
        if box.x1 < 40 or not box.text.strip():
            continue
        if rows and abs(box.cy - rows[-1][0].cy) < 42:
            rows[-1].append(box)
        else:
            rows.append([box])

    chats: list[dict[str, Any]] = []
    for row in rows:
        # Top-most left-most box in each ~64px chat row is the chat title (below it is preview snippet)
        row.sort(key=lambda b: (b.y1, b.x1))
        title_box = next(
            (b for b in row if b.x1 < sidebar_width * 0.65 and not _TIMESTAMP_RE.match(b.text.strip())),
            row[0],
        )
        preview_boxes = [b for b in row if b is not title_box and b.y1 > title_box.y1 + 10]
        chats.append(
            {
                "title": title_box.text.strip(),
                "preview": " ".join(b.text.strip() for b in preview_boxes).strip(),
                "row_y": title_box.cy + 8,
            }
        )
    return chats


class MessageDeduplicator:
    """Tracks previously observed incoming messages per chat to emit only new ones."""

    def __init__(self, max_per_chat: int = 200) -> None:
        self._max_per_chat = max_per_chat
        self._seen: dict[str, deque[str]] = {}

    def diff_new_incoming(self, chat_title: str, messages: list[ChatMessage]) -> list[str]:
        incoming = [m.text for m in messages if m.side == "incoming" and m.text.strip()]
        if not incoming:
            return []

        history = self._seen.get(chat_title)
        if history is None:
            # Cold observation: emit only trailing incoming messages after the last outgoing bubble
            trailing: list[str] = []
            for msg in reversed(messages):
                if msg.side == "outgoing":
                    break
                if msg.text.strip():
                    trailing.append(msg.text.strip())
            trailing.reverse()
            new_msgs = trailing[-3:]
            self._seen[chat_title] = deque(incoming[-self._max_per_chat :], maxlen=self._max_per_chat)
            return new_msgs

        # Incremental observation: find the latest message already in history and take everything after it
        seen_set = set(history)
        last_seen_idx = -1
        for idx, text in enumerate(incoming):
            if text in seen_set:
                last_seen_idx = idx
        new_msgs = incoming[last_seen_idx + 1 :]
        for text in new_msgs:
            history.append(text)
        return new_msgs


class VisionEngine:
    """RapidOCR wrapper decoupled from X11 for fast offline & in-container OCR."""

    def __init__(
        self,
        *,
        min_score: float = 0.55,
        ocr_fn: Callable[[np.ndarray], Any] | None = None,
    ) -> None:
        self._min_score = min_score
        self._ocr_fn = ocr_fn

    def _get_ocr(self) -> Callable[[np.ndarray], Any]:
        if self._ocr_fn is None:
            from rapidocr_onnxruntime import RapidOCR

            self._ocr_fn = RapidOCR()
        return self._ocr_fn

    def ocr(self, img: Image.Image) -> list[OCRBox]:
        arr = np.asarray(img.convert("RGB"))
        result, _ = self._get_ocr()(arr)
        if not result:
            return []
        boxes: list[OCRBox] = []
        for item in result:
            quad, text, score = item[0], str(item[1]), float(item[2])
            if score < self._min_score or not text.strip():
                continue
            xs = [int(p[0]) for p in quad]
            ys = [int(p[1]) for p in quad]
            boxes.append(
                OCRBox(
                    text=text.strip(),
                    x1=min(xs),
                    y1=min(ys),
                    x2=max(xs),
                    y2=max(ys),
                    score=score,
                )
            )
        return boxes
