import pytest
from PIL import Image, ImageDraw

from wexel.config import Settings
from wexel.engine import WexelEngine
from wexel.guard import GuardError
from wexel.vision import OCRBox, VisionEngine, region_changed
from wexel.x11 import Rect, WindowInfo


class _FakeX11:
    def __init__(self, *, fail_first_paste: bool = False, fail_all_pastes: bool = False) -> None:
        self.win = WindowInfo("100", Rect(0, 0, 1280, 800), "微信", "wechat")
        self.fail_first_paste = fail_first_paste
        self.fail_all_pastes = fail_all_pastes
        self.paste_calls = 0
        self.return_calls = 0
        self.input_has_text = False
        self.msg_count = 0

    def pick_primary_window(self):
        return self.win

    def focus_window(self, win, *, maximize_if_main=True):
        return win

    def click(self, x, y, *, button=1, double=False):
        pass

    def hotkey(self, *keys):
        if "Return" in keys:
            self.return_calls += 1
            if self.input_has_text:
                self.input_has_text = False
                self.msg_count += 1
        elif "BackSpace" in keys:
            self.input_has_text = False

    def paste_text(self, text):
        self.paste_calls += 1
        if self.fail_all_pastes:
            return
        if self.fail_first_paste and self.paste_calls == 1:
            return
        self.input_has_text = True

    def capture(self, region=None):
        w = region.width if region else 1280
        h = region.height if region else 800
        img = Image.new("RGB", (w, h), (250, 250, 250))
        draw = ImageDraw.Draw(img)
        # Input box sits at y >= 650; render black text pixels when pasted
        if region and region.y >= 600 and self.input_has_text:
            draw.rectangle((20, 20, 140, 40), fill=(30, 30, 30))
        # Messages pane sits at y == 80; render bubble when sent
        if region and region.y == 80 and self.msg_count > 0:
            draw.rectangle((500, 100, 700, 130), fill=(149, 236, 105))
        return img


class _FakeDB:
    def __init__(self, x11: _FakeX11, *, db_commits: bool = True) -> None:
        self._x11 = x11
        self._db_commits = db_commits
        self.self_wxid = "wxid_self"

    def ensure_ready(self) -> bool:
        return True

    def resolve_chat(self, target: str):
        return ("wxid_target", "文件传输助手")

    def latest_outgoing_marker(self, chat_id: str) -> tuple[int, int]:
        if not self._db_commits:
            return (1000, 5)
        return (1000 + self._x11.msg_count, 5 + self._x11.msg_count)


class _FakeVision(VisionEngine):
    def ocr(self, img):
        return [OCRBox("文件传输助手", 20, 10, 150, 35, 0.99)]


def test_region_changed_ignores_green_caret_blink():
    empty = Image.new("RGB", (300, 120), (255, 255, 255))
    with_caret = empty.copy()
    ImageDraw.Draw(with_caret).rectangle((10, 15, 11, 36), fill=(7, 193, 96))  # WeChat green caret
    assert not region_changed(empty, with_caret, ignore_green_caret=True)

    with_text = empty.copy()
    ImageDraw.Draw(with_text).rectangle((15, 18, 40, 32), fill=(30, 30, 30))
    assert region_changed(empty, with_text, ignore_green_caret=True)


@pytest.mark.asyncio
async def test_deliver_retries_eaten_paste_and_verifies_in_db(monkeypatch):
    monkeypatch.setattr("wexel.engine.time.sleep", lambda _: None)
    x11 = _FakeX11(fail_first_paste=True)
    engine = WexelEngine(
        Settings(allowlist="文件传输助手"),
        x11=x11,
        vision=_FakeVision(),
        db=_FakeDB(x11, db_commits=True),
    )
    res = await engine.send_text("文件传输助手", "hello")
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["attempts"] == 1
    assert x11.paste_calls == 2  # first paste eaten, retried cleanly before Return
    assert x11.return_calls == 1


@pytest.mark.asyncio
async def test_deliver_raises_502_when_never_confirmed(monkeypatch):
    monkeypatch.setattr("wexel.engine.time.sleep", lambda _: None)
    x11 = _FakeX11(fail_all_pastes=False)
    engine = WexelEngine(
        Settings(allowlist="文件传输助手"),
        x11=x11,
        vision=_FakeVision(),
        db=_FakeDB(x11, db_commits=False),
    )
    # Speed up confirmation polling loop in unit test
    monkeypatch.setattr(engine, "_confirm_delivery_sync", lambda *a, **kw: False)
    with pytest.raises(GuardError) as exc:
        await engine.send_text("文件传输助手", "never committed")
    assert exc.value.code == "delivery_unverified"
    assert exc.value.status_code == 502
