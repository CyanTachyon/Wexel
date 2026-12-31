from __future__ import annotations

import os
import re
import subprocess
import time
from dataclasses import dataclass

try:
    from mss import MSS as _MSS
except ImportError:
    from mss import mss as _MSS
from PIL import Image


@dataclass(frozen=True)
class Rect:
    x: int
    y: int
    width: int
    height: int

    def as_bbox(self) -> tuple[int, int, int, int]:
        return (self.x, self.y, self.x + self.width, self.y + self.height)


@dataclass(frozen=True)
class WindowInfo:
    window_id: str
    rect: Rect
    title: str
    wm_class: str


_GEOM_POS_RE = re.compile(r"Position:\s*(-?\d+),(-?\d+)")
_GEOM_SIZE_RE = re.compile(r"Geometry:\s*(\d+)x(\d+)")


class X11Controller:
    """Thin X11 display, window, input, and clipboard controller."""

    def __init__(self, display: str = ":99", screen_width: int = 1280, screen_height: int = 800) -> None:
        self.display = display
        self.screen_width = screen_width
        self.screen_height = screen_height
        self._env = {**os.environ, "DISPLAY": display}

    def _run(
        self,
        cmd: list[str],
        *,
        timeout: float = 5.0,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            env=self._env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
        )

    def capture(self, region: Rect | None = None) -> Image.Image:
        with _MSS(display=self.display) as sct:
            if region is None:
                monitor = {
                    "left": 0,
                    "top": 0,
                    "width": self.screen_width,
                    "height": self.screen_height,
                }
            else:
                left = max(0, min(region.x, self.screen_width - 1))
                top = max(0, min(region.y, self.screen_height - 1))
                width = max(1, min(region.width, self.screen_width - left))
                height = max(1, min(region.height, self.screen_height - top))
                monitor = {"left": left, "top": top, "width": width, "height": height}
            raw = sct.grab(monitor)
            return Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")

    def find_wechat_windows(self) -> list[WindowInfo]:
        ids: list[str] = []
        for args in (
            ["xdotool", "search", "--onlyvisible", "--class", "wechat"],
            ["xdotool", "search", "--onlyvisible", "--name", "微信|WeChat|Weixin"],
        ):
            res = self._run(args)
            if res.returncode == 0 and res.stdout.strip():
                for wid in res.stdout.strip().splitlines():
                    wid = wid.strip()
                    if wid and wid not in ids:
                        ids.append(wid)

        windows: list[WindowInfo] = []
        for wid in ids:
            info = self._inspect_window(wid)
            if info and info.rect.width >= 100 and info.rect.height >= 100:
                windows.append(info)
        return windows

    def _inspect_window(self, wid: str) -> WindowInfo | None:
        geom = self._run(["xdotool", "getwindowgeometry", wid])
        if geom.returncode != 0:
            return None
        pos_m = _GEOM_POS_RE.search(geom.stdout)
        size_m = _GEOM_SIZE_RE.search(geom.stdout)
        if not pos_m or not size_m:
            return None
        rect = Rect(
            x=int(pos_m.group(1)),
            y=int(pos_m.group(2)),
            width=int(size_m.group(1)),
            height=int(size_m.group(2)),
        )
        name_res = self._run(["xdotool", "getwindowname", wid])
        title = name_res.stdout.strip() if name_res.returncode == 0 else ""
        cls_res = self._run(["xprop", "-id", wid, "WM_CLASS"])
        wm_class = cls_res.stdout.strip() if cls_res.returncode == 0 else ""
        return WindowInfo(window_id=wid, rect=rect, title=title, wm_class=wm_class)

    def pick_primary_window(self) -> WindowInfo | None:
        windows = self.find_wechat_windows()
        if not windows:
            return None
        return max(windows, key=lambda w: w.rect.width * w.rect.height)

    def focus_window(self, win: WindowInfo, *, maximize_if_main: bool = True) -> WindowInfo:
        self._run(["xdotool", "windowactivate", win.window_id])
        self._run(["xdotool", "windowfocus", win.window_id])
        time.sleep(0.08)
        if maximize_if_main and win.rect.width >= 560:
            if win.rect.width < self.screen_width - 20 or win.rect.height < self.screen_height - 40:
                self._run(
                    [
                        "wmctrl",
                        "-i",
                        "-r",
                        win.window_id,
                        "-b",
                        "add,maximized_vert,maximized_horz",
                    ]
                )
                time.sleep(0.15)
                updated = self._inspect_window(win.window_id)
                if updated:
                    return updated
        return win

    def click(self, x: int, y: int, *, button: int = 1, double: bool = False) -> None:
        if double:
            self._run(
                [
                    "xdotool",
                    "mousemove",
                    str(x),
                    str(y),
                    "sleep",
                    "0.03",
                    "click",
                    "--repeat",
                    "2",
                    "--delay",
                    "60",
                    str(button),
                ],
                check=True,
            )
        else:
            self._run(
                ["xdotool", "mousemove", str(x), str(y), "sleep", "0.03", "click", str(button)],
                check=True,
            )

    def scroll(self, x: int, y: int, clicks: int) -> None:
        button = "4" if clicks > 0 else "5"
        count = max(1, abs(clicks))
        self._run(
            ["xdotool", "mousemove", str(x), str(y), "click", "--repeat", str(count), "--delay", "30", button],
            check=True,
        )

    def hotkey(self, *keys: str) -> None:
        for key in keys:
            self._run(["xdotool", "key", "--clearmodifiers", key], check=True)

    def set_clipboard(self, payload: bytes, mime_type: str = "text/plain;charset=utf-8") -> None:
        # Must redirect stdout/stderr to DEVNULL because xclip forks a background
        # selection owner that inherits open pipes and would hang capture_output=True.
        cmd = ["xclip", "-selection", "clipboard", "-i"]
        if mime_type != "text/plain;charset=utf-8":
            cmd.extend(["-t", mime_type])
        proc = subprocess.Popen(
            cmd,
            env=self._env,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdin is not None
        proc.stdin.write(payload)
        proc.stdin.close()
        proc.wait(timeout=3.0)

    def paste_text(self, text: str) -> None:
        self.set_clipboard(text.encode("utf-8"))
        time.sleep(0.12)
        self.hotkey("ctrl+v")

    def paste_image(self, png_bytes: bytes) -> None:
        self.set_clipboard(png_bytes, mime_type="image/png")
        time.sleep(0.15)
        self.hotkey("ctrl+v")
