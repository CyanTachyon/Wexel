from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_V2_MAGIC = b"\x07\x08V2\x08\x07"
_MAX_MEDIA_BYTES = 40 * 1024 * 1024
_HEX32_PACKED_RE = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_HEX32_XML_RE = re.compile(rb'\b(?:md5|originsourcemd5)=["\']([0-9a-fA-F]{32})["\']')
_KEY_STAT_RE = re.compile(r"^key_(\d+)_")
_ACCOUNT_SUFFIX_RE = re.compile(r"_[a-zA-Z0-9]{4}$")

_ORIGINAL_SUFFIXES = (".dat", "_h.dat", "_h_M.dat", ".jpg", ".png")
_THUMBNAIL_SUFFIXES = ("_t.dat", "_t_M.dat", "_b.dat", "_w.dat", "_c.dat")


def detect_image_mime(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data.startswith(b"wxgf"):
        return "wxgf"
    return None


def derive_v2_keys(data_dir: Path, account_dir_name: str) -> list[tuple[bytes, int]]:
    """Derive V2 .dat AES-128-ECB + XOR key candidates from local kvcomm statistic filenames."""
    cleaned = _ACCOUNT_SUFFIX_RE.sub("", account_dir_name)
    kvcomm = data_dir / "home" / ".xwechat" / "net" / "kvcomm"
    if not kvcomm.is_dir():
        return []
    seen: set[int] = set()
    keys: list[tuple[bytes, int]] = []
    for p in sorted(kvcomm.glob("key_*.statistic")):
        m = _KEY_STAT_RE.match(p.name)
        if not m:
            continue
        uin = int(m.group(1))
        if 0 < uin <= 0xFFFFFFFF and uin not in seen:
            seen.add(uin)
            aes_key = hashlib.md5(f"{uin}{cleaned}".encode("utf-8")).hexdigest()[:16].encode("ascii")
            keys.append((aes_key, uin & 0xFF))
    return keys


def decode_wechat_dat(raw: bytes, v2_keys: list[tuple[bytes, int]]) -> tuple[str, bytes] | None:
    """Decode plain, WeChat 4.x V2 (AES-ECB + XOR), or legacy uniform-XOR image .dat files."""
    if not raw or len(raw) > _MAX_MEDIA_BYTES:
        return None
    mime = detect_image_mime(raw)
    if mime:
        return mime, raw

    if raw.startswith(_V2_MAGIC) and len(raw) >= 31:
        size, tail = struct.unpack("<II", raw[6:14])
        aligned = (size // 16 + 1) * 16
        if aligned <= len(raw) - 15 and tail <= len(raw) - 15 - aligned:
            enc_prefix = raw[15 : 15 + aligned]
            rest = raw[15 + aligned :]
            for aes_key, xor_byte in v2_keys:
                block = Cipher(algorithms.AES(aes_key), modes.ECB()).decryptor().update(enc_prefix)
                pad = block[-1]
                if not (1 <= pad <= 16) or block[-pad:] != bytes([pad]) * pad:
                    continue
                prefix = block[:-pad]
                if len(prefix) != size:
                    continue
                plain = (
                    prefix
                    + (rest[:-tail] if tail else rest)
                    + (bytes(b ^ xor_byte for b in rest[-tail:]) if tail else b"")
                )
                mime = detect_image_mime(plain)
                if mime:
                    return mime, plain

    # Legacy uniform single-byte XOR image
    for magic in (b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"GIF89a", b"GIF87a"):
        if len(raw) >= len(magic):
            xor_byte = raw[0] ^ magic[0]
            if bytes(b ^ xor_byte for b in raw[: len(magic)]) == magic:
                plain = bytes(b ^ xor_byte for b in raw)
                mime = detect_image_mime(plain)
                if mime:
                    return mime, plain
    return None


def extract_image_hashes(body: bytes, packed: bytes) -> list[str]:
    hashes: list[str] = []
    for raw_h in _HEX32_PACKED_RE.findall(packed) + _HEX32_XML_RE.findall(body):
        h = raw_h.decode("ascii").lower()
        if h not in hashes:
            hashes.append(h)
    return hashes


def locate_and_decode_image(
    db_root: Path,
    data_dir: Path,
    chat_id: str,
    body: bytes,
    packed: bytes,
) -> tuple[str, bytes, str] | None:
    """Find and decode an image for a chat message -> (mime_type, bytes, 'original'|'thumbnail')."""
    hashes = extract_image_hashes(body, packed)
    if not hashes:
        return None

    account_root = db_root.parent
    chat_hash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
    attach_dir = account_root / "msg" / "attach" / chat_hash
    img_dirs = sorted(attach_dir.glob("*/Img"), reverse=True) if attach_dir.is_dir() else []
    bubble_dirs = sorted((account_root / "cache").glob(f"*/Message/{chat_hash}/Bubble"), reverse=True)
    search_dirs = img_dirs + bubble_dirs
    if not search_dirs:
        return None

    v2_keys = derive_v2_keys(data_dir, account_root.name)
    resolved_root = account_root.resolve()

    # Prefer original images first; fall back to thumbnails (or when original decodes to wxgf)
    for variant, suffixes in (("original", _ORIGINAL_SUFFIXES), ("thumbnail", _THUMBNAIL_SUFFIXES)):
        for h in hashes:
            for suffix in suffixes:
                for directory in search_dirs:
                    candidate = directory / f"{h}{suffix}"
                    if not candidate.is_file():
                        continue
                    try:
                        if not candidate.resolve().is_relative_to(resolved_root):
                            continue
                        raw = candidate.read_bytes()
                    except OSError:
                        continue
                    decoded = decode_wechat_dat(raw, v2_keys)
                    if decoded is None:
                        continue
                    mime, img_bytes = decoded
                    if mime == "wxgf":
                        continue
                    actual_variant = "thumbnail" if (variant == "thumbnail" or "/Bubble/" in str(candidate)) else "original"
                    return mime, img_bytes, actual_variant
    return None
