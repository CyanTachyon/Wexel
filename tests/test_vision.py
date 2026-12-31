from PIL import Image, ImageDraw

from wexel.guard import titles_match
from wexel.vision import (
    ChatMessage,
    MessageDeduplicator,
    OCRBox,
    classify_ui_state,
    detect_unread_dots,
    find_auto_login_button,
    find_search_dropdown_match,
    parse_header_title,
    parse_messages,
    parse_sidebar_chats,
)
from wexel.x11 import Rect


def test_detect_unread_dots_filters_noise_and_finds_badges():
    img = Image.new("RGB", (250, 500), (245, 245, 245))
    draw = ImageDraw.Draw(img)
    # Row 1: small red badge dot (#FA5151) near top-right of avatar
    draw.ellipse((46, 18, 60, 32), fill=(250, 81, 81))
    # Row 3: numbered pill badge
    draw.rounded_rectangle((42, 148, 68, 166), radius=8, fill=(250, 81, 81))
    draw.text((50, 151), "3", fill=(255, 255, 255))
    # Noise: tiny 2x2 red speck and huge red banner
    draw.rectangle((20, 300, 22, 302), fill=(250, 81, 81))
    draw.rectangle((10, 350, 80, 420), fill=(250, 81, 81))

    dots = detect_unread_dots(img)
    assert len(dots) == 2
    assert 20 <= dots[0].y <= 30
    assert 150 <= dots[1].y <= 165


def test_classify_ui_state():
    assert classify_ui_state(None, []) == "starting"
    assert classify_ui_state(Rect(0, 0, 1280, 800), []) == "main"
    assert classify_ui_state(
        Rect(480, 200, 280, 400),
        [OCRBox("扫码登录", 80, 300, 200, 325, 0.98)],
    ) == "login_qr"
    assert classify_ui_state(
        Rect(480, 200, 280, 400),
        [OCRBox("需在手机上完成登录", 60, 300, 220, 325, 0.98)],
    ) == "login_confirm"
    assert classify_ui_state(
        Rect(480, 200, 280, 400),
        [OCRBox("登录", 120, 290, 160, 315, 1.0), OCRBox("切换账号", 60, 340, 120, 360, 1.0)],
    ) == "login_saved"


def test_parse_messages_and_deduplicator():
    pane_w = 900
    boxes = [
        OCRBox("14:32", 420, 10, 480, 28, 0.99),  # centered timestamp -> ignored
        OCRBox("你好呀", 80, 50, 180, 72, 0.98),
        OCRBox("第二行补充", 80, 78, 220, 100, 0.97),  # merged into same incoming bubble
        OCRBox("收到喵！", 720, 140, 820, 162, 0.99),  # outgoing
        OCRBox("晚点聊", 80, 210, 170, 232, 0.96),  # trailing incoming
    ]
    msgs = parse_messages(boxes, pane_w)
    assert len(msgs) == 3
    assert msgs[0].side == "incoming" and msgs[0].text == "你好呀\n第二行补充"
    assert msgs[1].side == "outgoing" and msgs[1].text == "收到喵！"
    assert msgs[2].side == "incoming" and msgs[2].text == "晚点聊"

    dedup = MessageDeduplicator()
    # First cold observation emits only trailing incoming after last outgoing
    assert dedup.diff_new_incoming("Alice", msgs) == ["晚点聊"]
    # Second scan with no change emits nothing
    assert dedup.diff_new_incoming("Alice", msgs) == []
    # New incoming message arrives
    msgs2 = msgs + [ChatMessage("incoming", "在吗？", 270, 292)]
    assert dedup.diff_new_incoming("Alice", msgs2) == ["在吗？"]


def test_parse_header_and_sidebar():
    header = parse_header_title(
        [
            OCRBox("测试小群 (3)", 24, 18, 160, 42, 0.98),
            OCRBox("...", 860, 18, 885, 40, 0.9),
        ],
        header_width=900,
    )
    assert header == "测试小群 (3)"

    chats = parse_sidebar_chats(
        [
            OCRBox("文件传输助手", 70, 16, 175, 34, 0.98),
            OCRBox("昨天", 210, 16, 240, 32, 0.95),
            OCRBox("[图片]", 70, 40, 120, 56, 0.92),
            OCRBox("Alice", 70, 82, 130, 100, 0.99),
            OCRBox("你好呀", 70, 106, 140, 122, 0.95),
        ],
        sidebar_width=250,
    )
    assert len(chats) == 2
    assert chats[0]["title"] == "文件传输助手"
    assert chats[1]["title"] == "Alice"
    assert chats[1]["preview"] == "你好呀"


def test_find_search_dropdown_match_skips_web_results():
    # WeChat 4.1 places web suggestions ABOVE 功能 for 文件传输助手
    boxes_feature = [
        OCRBox("搜索网络结果", 47, 49, 122, 63, 0.99),
        OCRBox("文件传输助手", 43, 81, 119, 95, 0.99),
        OCRBox("功能", 22, 250, 50, 267, 1.0),
        OCRBox("文件传输助手", 68, 297, 152, 313, 0.99),
    ]
    matched = find_search_dropdown_match(boxes_feature, "文件传输助手", titles_match)
    assert matched is not None
    assert matched.y1 == 297

    # For contacts, 联系人 appears before 更多 / 搜索网络结果
    boxes_contact = [
        OCRBox("联系人", 22, 1, 61, 17, 1.0),
        OCRBox("Alice", 66, 46, 133, 68, 0.99),
        OCRBox("更多", 22, 96, 50, 114, 1.0),
        OCRBox("搜索网络结果", 49, 194, 123, 209, 0.99),
        OCRBox("Alice", 43, 225, 89, 243, 0.99),
    ]
    matched_contact = find_search_dropdown_match(boxes_contact, "Alice", titles_match)
    assert matched_contact is not None
    assert matched_contact.y1 == 46


def test_find_auto_login_button():
    saved_boxes = [
        OCRBox("BotUser", 106, 181, 174, 207, 0.99),
        OCRBox("登录", 123, 285, 159, 309, 1.0),
        OCRBox("切换账号", 58, 335, 118, 356, 1.0),
    ]
    res = find_auto_login_button("login_saved", saved_boxes)
    assert res is not None and res[0] == "login" and res[1].text == "登录"

    expired_boxes = [
        OCRBox("二维码已失效", 80, 220, 200, 245, 0.99),
        OCRBox("刷新", 120, 260, 160, 285, 1.0),
    ]
    res2 = find_auto_login_button("login_qr", expired_boxes)
    assert res2 is not None and res2[0] == "refresh_qr"

    fresh_qr = [OCRBox("扫码登录", 100, 250, 180, 275, 0.99)]
    assert find_auto_login_button("login_qr", fresh_qr) is None
