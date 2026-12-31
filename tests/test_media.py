import hashlib
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from wexel.media import decode_wechat_dat, derive_v2_keys, locate_and_decode_image


def _encode_v2_dat(plain: bytes, aes_key: bytes, xor_byte: int, aes_len: int = 16, tail_len: int = 4) -> bytes:
    prefix = plain[:aes_len]
    pad_len = 16 - (len(prefix) % 16)
    padded = prefix + bytes([pad_len]) * pad_len
    enc_prefix = Cipher(algorithms.AES(aes_key), modes.ECB()).encryptor().update(padded)
    middle = plain[aes_len : len(plain) - tail_len]
    tail = bytes(b ^ xor_byte for b in plain[len(plain) - tail_len :])
    hdr = b"\x07\x08V2\x08\x07" + struct.pack("<II", len(prefix), tail_len) + b"\x00"
    return hdr + enc_prefix + middle + tail


def test_decode_v2_and_legacy_xor_and_wxgf_fallback(tmp_path):
    fake_png = b"\x89PNG\r\n\x1a\n" + b"\x11\x22\x33\x44" * 16
    fake_jpg = b"\xff\xd8\xff\xe0" + b"\x55\x66\x77\x88" * 16
    uin = 1234567890
    account = "wxid_demo123"
    aes_key = hashlib.md5(f"{uin}{account}".encode()).hexdigest()[:16].encode("ascii")
    xor_byte = uin & 0xFF

    # 1. V2 AES-ECB + XOR decode
    v2_bytes = _encode_v2_dat(fake_png, aes_key, xor_byte)
    assert decode_wechat_dat(v2_bytes, [(aes_key, xor_byte)]) == ("image/png", fake_png)

    # 2. Legacy uniform XOR decode
    legacy = bytes(b ^ 0x5A for b in fake_jpg)
    assert decode_wechat_dat(legacy, []) == ("image/jpeg", fake_jpg)

    # 3. Full locate_and_decode_image with kvcomm key derivation + wxgf fallback to thumbnail
    kvcomm = tmp_path / "home" / ".xwechat" / "net" / "kvcomm"
    kvcomm.mkdir(parents=True)
    (kvcomm / f"key_{uin}_1_1_1_3600_input.statistic").write_bytes(b"")

    acct_root = tmp_path / "home" / "xwechat_files" / f"{account}_abcd"
    db_root = acct_root / "db_storage"
    db_root.mkdir(parents=True)

    chat_id = "wxid_friend"
    chat_hash = hashlib.md5(chat_id.encode()).hexdigest()
    img_dir = acct_root / "msg" / "attach" / chat_hash / "2027-01" / "Img"
    img_dir.mkdir(parents=True)
    img_hash = "0123456789abcdef0123456789abcdef"

    # Original decodes to wxgf -> should fall back to _t.dat JPEG thumbnail!
    (img_dir / f"{img_hash}.dat").write_bytes(_encode_v2_dat(b"wxgf" + b"\x00" * 40, aes_key, xor_byte))
    (img_dir / f"{img_hash}_t.dat").write_bytes(_encode_v2_dat(fake_jpg, aes_key, xor_byte))

    keys = derive_v2_keys(tmp_path, acct_root.name)
    assert keys == [(aes_key, xor_byte)]

    res = locate_and_decode_image(db_root, tmp_path, chat_id, b"", img_hash.encode("ascii"))
    assert res == ("image/jpeg", fake_jpg, "thumbnail")
