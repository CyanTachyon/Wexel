import pytest

from wexel.guard import GuardError, SendGuard, normalize_title, titles_match


def test_normalize_and_match_titles():
    assert normalize_title("  文件传输助手  ") == "文件传输助手"
    assert normalize_title("核心小群 (5)") == "核心小群"
    assert normalize_title("核心小群（12）") == "核心小群"
    assert titles_match("核心小群", "核心小群 (5)")
    assert titles_match("Alice🍥", "Alice")
    assert titles_match("Alice", "Alice🍥")
    assert titles_match("测试🉐", "测试得")
    assert titles_match("测试🉐", "测试")
    assert titles_match("小🐱猫 (3)", "小猫")
    assert titles_match("非常长的研发测试群名称", "非常长的研发...")
    assert titles_match("非常长的研发测试群名称", "非常长的研发…")
    # Too-short truncated prefixes must NOT falsely match
    assert not titles_match("非常长的研发测试群名称", "非常...")
    assert not titles_match("研发", "研发通知群")


def test_allowlist_and_rate_limit():
    now = [100.0]
    guard = SendGuard(
        allowlist=["文件传输助手", "核心小群 (3)"],
        allow_all_unsafe=False,
        rate_limit_per_min=2,
        clock=lambda: now[0],
    )

    guard.check_target("文件传输助手")
    guard.check_target("核心小群")

    with pytest.raises(GuardError) as exc:
        guard.check_target("公司大群")
    assert exc.value.code == "target_not_allowed"
    assert exc.value.status_code == 403

    guard.check_rate_limit()
    guard.record_send()
    now[0] += 10.0
    guard.check_rate_limit()
    guard.record_send()

    with pytest.raises(GuardError) as exc:
        guard.check_rate_limit()
    assert exc.value.code == "rate_limited"
    assert exc.value.status_code == 429

    # After 60s window passes, sending is allowed again
    now[0] += 51.0
    guard.check_rate_limit()


def test_header_verification():
    guard = SendGuard(allowlist=["测试小群"])
    guard.verify_header("测试小群", "测试小群 (4)")
    with pytest.raises(GuardError) as exc:
        guard.verify_header("测试小群", "老板")
    assert exc.value.code == "header_mismatch"
    assert exc.value.status_code == 409
