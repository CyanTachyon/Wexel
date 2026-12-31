import hashlib
import hmac
import os
import struct

from wexel.db import (
    decode_message_content,
    overlay_committed_wal,
    parse_appmsg_text,
    unmask_keyspec,
    verify_page1_key,
)


def _make_fake_page1(key32: bytes, salt16: bytes) -> bytes:
    body = os.urandom(4016)  # bytes 16..4032 (encrypted content + IV)
    mac_salt = bytes(b ^ 0x3A for b in salt16)
    mac_key = hashlib.pbkdf2_hmac("sha512", key32, mac_salt, 2, 32)
    mac = hmac.new(mac_key, body + b"\x01\x00\x00\x00", hashlib.sha512).digest()
    return salt16 + body + mac


def test_verify_page1_key_and_unmask_keyspec():
    key32 = os.urandom(32)
    salt16 = os.urandom(16)
    page1 = _make_fake_page1(key32, salt16)
    assert verify_page1_key(key32, page1)
    assert not verify_page1_key(os.urandom(32), page1)

    plain_ks = f"x'{key32.hex()}{salt16.hex()}'".encode("ascii")
    assert len(plain_ks) == 99

    # Unmasked (mask == 0)
    assert unmask_keyspec(plain_ks, salt16) == key32.hex()

    # Masked with random 32-byte repeating XOR mask (WeChat 4.1 style)
    mask = os.urandom(32)
    masked_ks = bytes(plain_ks[i] ^ mask[i % 32] for i in range(99))
    assert unmask_keyspec(masked_ks, salt16) == key32.hex()


def test_decode_message_content_and_appmsg_xml():
    # Plain text with group sender prefix
    text, sender = decode_message_content(1, b"wxid_alice:\nhello group!")
    assert text == "hello group!"
    assert sender == "wxid_alice"

    # Non-text placeholder
    text, _ = decode_message_content(47, b"<msg/>")
    assert text == "[表情]"

    # Quoted reply XML (type 49)
    xml = (
        "<msg><appmsg>"
        "<title>好的收到</title>"
        "<refermsg><type>1</type><displayname>Alice🍥</displayname><content>你好？</content></refermsg>"
        "</appmsg></msg>"
    )
    parsed = parse_appmsg_text(xml)
    assert "好的收到" in parsed
    assert "Alice🍥: 你好？" in parsed

    # XXE / DOCTYPE safely rejected
    assert parse_appmsg_text("<!DOCTYPE foo><msg><appmsg><title>x</title></appmsg></msg>") == "[卡片消息]"


def test_overlay_committed_wal_applies_committed_and_ignores_uncommitted(tmp_path):
    pg_sz = 4096
    db_file = tmp_path / "base.db"
    wal_file = tmp_path / "base.db-wal"
    dst_file = tmp_path / "snap.db"

    db_file.write_bytes(b"\x01" * pg_sz + b"\x02" * pg_sz)
    s1, s2 = 0x11223344, 0x55667788
    wal_hdr = struct.pack(">8I", 0x377F0682, 3007000, pg_sz, 1, s1, s2, 0, 0)
    # Frame 0: pgno 2 updated & committed (db_sz=2)
    f0 = struct.pack(">6I", 2, 2, s1, s2, 0, 0) + (b"\xAA" * pg_sz)
    # Frame 1: pgno 1 updated but UNCOMMITTED (db_sz=0) -> must be ignored!
    f1 = struct.pack(">6I", 1, 0, s1, s2, 0, 0) + (b"\xBB" * pg_sz)
    # Frame 2: stale salt frame -> must be ignored!
    f2 = struct.pack(">6I", 1, 2, s1 + 1, s2, 0, 0) + (b"\xCC" * pg_sz)
    wal_file.write_bytes(wal_hdr + f0 + f1 + f2)

    overlay_committed_wal(db_file, wal_file, dst_file)
    out = dst_file.read_bytes()
    assert len(out) == 2 * pg_sz
    assert out[:pg_sz] == b"\x01" * pg_sz  # uncommitted frame 1 ignored
    assert out[pg_sz:] == b"\xAA" * pg_sz  # committed frame 0 applied
