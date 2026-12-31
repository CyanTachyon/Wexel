from __future__ import annotations

import ctypes as C
import glob
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import struct
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from wexel.guard import titles_match
from wexel.media import locate_and_decode_image

logger = logging.getLogger("wexel.db")

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_MSG_SHARD_RE = re.compile(r"message_[0-9]+\.db")
_MSG_TABLE_RE = re.compile(r"Msg_[0-9a-f]{32}")
_ACCOUNT_SUFFIX_RE = re.compile(r"_[0-9a-fA-F]{4}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_TYPE_PLACEHOLDERS = {
    3: "[图片]",
    34: "[语音]",
    43: "[视频]",
    47: "[表情]",
    48: "[位置]",
    10000: "[系统消息]",
}

_SQLCIPHER_LIB: C.CDLL | None = None
_ZSTD_LIB: C.CDLL | None = None


def _load_sqlcipher() -> C.CDLL:
    global _SQLCIPHER_LIB
    if _SQLCIPHER_LIB is not None:
        return _SQLCIPHER_LIB
    candidates = [
        os.environ.get("WEXEL_SQLCIPHER_LIB", ""),
        *sorted(glob.glob("/usr/lib/*/libsqlcipher.so*")),
        "/usr/lib/libsqlcipher.so",
    ]
    lib_path = next((p for p in candidates if p and Path(p).exists()), None)
    if not lib_path:
        raise RuntimeError("libsqlcipher shared library not found")
    lib = C.CDLL(lib_path)
    lib.sqlite3_open_v2.argtypes = [C.c_char_p, C.POINTER(C.c_void_p), C.c_int, C.c_char_p]
    lib.sqlite3_open_v2.restype = C.c_int
    lib.sqlite3_close.argtypes = [C.c_void_p]
    lib.sqlite3_key.argtypes = [C.c_void_p, C.c_void_p, C.c_int]
    lib.sqlite3_key.restype = C.c_int
    lib.sqlite3_exec.argtypes = [C.c_void_p, C.c_char_p, C.c_void_p, C.c_void_p, C.c_void_p]
    lib.sqlite3_exec.restype = C.c_int
    lib.sqlite3_busy_timeout.argtypes = [C.c_void_p, C.c_int]
    _SQLCIPHER_LIB = lib
    return lib


def _load_zstd() -> C.CDLL | None:
    global _ZSTD_LIB
    if _ZSTD_LIB is not None:
        return _ZSTD_LIB
    candidates = [*sorted(glob.glob("/usr/lib/*/libzstd.so*")), "/usr/lib/libzstd.so"]
    lib_path = next((p for p in candidates if Path(p).exists()), None)
    if not lib_path:
        return None
    lib = C.CDLL(lib_path)
    lib.ZSTD_getFrameContentSize.argtypes = [C.c_void_p, C.c_size_t]
    lib.ZSTD_getFrameContentSize.restype = C.c_ulonglong
    lib.ZSTD_decompress.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    lib.ZSTD_decompress.restype = C.c_size_t
    lib.ZSTD_isError.argtypes = [C.c_size_t]
    lib.ZSTD_isError.restype = C.c_uint
    _ZSTD_LIB = lib
    return lib


def decompress_zstd(data: bytes) -> bytes:
    """Decompress zstd-framed message payloads with a 4 MB safety cap."""
    if not data.startswith(_ZSTD_MAGIC):
        return data
    lib = _load_zstd()
    if lib is None:
        return data
    frame_size = int(lib.ZSTD_getFrameContentSize(data, len(data)))
    # ZSTD_CONTENTSIZE_UNKNOWN = (uint64)-1, ZSTD_CONTENTSIZE_ERROR = (uint64)-2
    if frame_size >= (1 << 63):
        frame_size = 4_000_000
    if frame_size <= 0 or frame_size > 4_000_000:
        return b""
    out = C.create_string_buffer(frame_size)
    written = int(lib.ZSTD_decompress(out, frame_size, data, len(data)))
    if lib.ZSTD_isError(written):
        return b""
    return out.raw[:written]


def verify_page1_key(key32: bytes, page1: bytes) -> bool:
    """Cryptographically verify a 32-byte raw SQLCipher 4 key against DB page 1 HMAC-SHA512."""
    if len(key32) != 32 or len(page1) != 4096:
        return False
    mac_salt = bytes(b ^ 0x3A for b in page1[:16])
    mac_key = hashlib.pbkdf2_hmac("sha512", key32, mac_salt, 2, 32)
    actual = hmac.new(mac_key, page1[16:4032] + b"\x01\x00\x00\x00", hashlib.sha512).digest()
    return hmac.compare_digest(actual, page1[4032:4096])


def unmask_keyspec(keyspec_buf: bytes, salt: bytes) -> str | None:
    """Recover the 64-hex raw SQLCipher key from a 99-byte (optionally 32B-XOR-masked) keyspec.

    Plaintext format: b"x'" + 64_hex_key + 32_hex_salt + b"'" (99 bytes).
    Handles both unmasked (mask == 0) and WeChat 4.1 32-byte repeating XOR mask identically.
    """
    if len(keyspec_buf) < 99 or len(salt) != 16:
        return None
    suffix = (salt.hex() + "'").encode("ascii")  # 33 bytes at offsets 66..98
    mask = bytes(keyspec_buf[i] ^ b"x'"[i] for i in range(2)) + bytes(
        keyspec_buf[66 + i] ^ suffix[i] for i in range(30)
    )
    plain = bytes(keyspec_buf[i] ^ mask[i % 32] for i in range(99))
    if not (plain.startswith(b"x'") and plain.endswith(suffix)):
        return None
    key_hex = plain[2:66].decode("ascii", errors="ignore")
    return key_hex if _HEX64_RE.fullmatch(key_hex) else None


def _find_wechat_pid() -> int | None:
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / "comm").read_text().strip() == "wechat":
                return int(entry.name)
        except OSError:
            continue
    return None


def extract_keys_from_wechat_mem(
    db_root: Path,
    wanted_rels: list[str],
    *,
    wechat_pid: int | None = None,
) -> dict[str, str]:
    """Read-only scan of same-user WeChat /proc/<pid>/mem to recover verified SQLCipher keys."""
    pid = wechat_pid if wechat_pid is not None else _find_wechat_pid()
    if pid is None:
        return {}

    pages: dict[str, bytes] = {}
    for rel in wanted_rels:
        p = db_root / rel
        if not p.exists():
            continue
        try:
            page = p.read_bytes()[:4096]
        except OSError:
            continue
        if len(page) == 4096 and not page.startswith(b"SQLite format 3\0"):
            pages[rel] = page
    if not pages:
        return {}

    chunks: list[tuple[int, int, bytes]] = []
    try:
        maps_lines = Path(f"/proc/{pid}/maps").read_text().splitlines()
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem_f:
            for line in maps_lines:
                parts = line.split()
                if len(parts) < 2 or "r" not in parts[1] or "w" not in parts[1]:
                    continue
                start, end = (int(x, 16) for x in parts[0].split("-"))
                pname = parts[5] if len(parts) > 5 else ""
                if (end - start) > 128 * 1024 * 1024 or pname.startswith("/dev/") or "[vvar]" in pname:
                    continue
                try:
                    mem_f.seek(start)
                    data = mem_f.read(end - start)
                    if data:
                        chunks.append((start, start + len(data), data))
                except OSError:
                    continue
    except OSError as exc:
        logger.debug("Cannot read /proc/%d/mem: %s", pid, exc)
        return {}

    def read_at(addr: int, size: int) -> bytes | None:
        if addr < 0x10000:
            return None
        for s, e, data in chunks:
            if s <= addr and addr + size <= e:
                off = addr - s
                return data[off : off + size]
        return None

    found: dict[str, str] = {}
    for rel, page in pages.items():
        salt = page[:16]
        for s, _, data in chunks:
            pos = data.find(salt)
            while pos != -1 and rel not in found:
                packed_ptr = struct.pack("<Q", s + pos)
                for s2, _, d2 in chunks:
                    p2 = d2.find(packed_ptr)
                    while p2 != -1 and rel not in found:
                        hdr = read_at(s2 + p2 - 64, 144)
                        # Verify SQLCipher codec_ctx signature: block_sz=16, page_sz=4096 at -48
                        if hdr and struct.unpack_from("<II", hdr, 16) == (16, 4096):
                            read_ctx_ptr = struct.unpack_from("<Q", hdr, 96)[0]
                            cctx = read_at(read_ctx_ptr, 48)
                            if cctx:
                                ks_ptr = struct.unpack_from("<Q", cctx, 32)[0]
                                ks = read_at(ks_ptr, 99)
                                if ks:
                                    khex = unmask_keyspec(ks, salt)
                                    if khex and verify_page1_key(bytes.fromhex(khex), page):
                                        found[rel] = khex
                        p2 = d2.find(packed_ptr, p2 + 8)
                pos = data.find(salt, pos + 16)
    return found


def overlay_committed_wal(db_bytes_path: Path, wal_path: Path, dst_path: Path) -> None:
    """Build a transactionally consistent snapshot by copying db + overlaying committed WAL frames.

    WCDB (WeChat 4.x) uses a custom WAL frame checksum that stock SQLCipher rejects during
    walIndexRecover(). Overlaying matching-salt frames up to the last commit marker (db_sz > 0)
    onto a disposable copy yields real-time uncheckpointed messages without ever opening live
    WeChat DB/SHM files with SQLite.
    """
    shutil.copy2(db_bytes_path, dst_path)
    if not wal_path.exists():
        return
    try:
        wal = wal_path.read_bytes()
    except OSError:
        return
    if len(wal) < 32:
        return
    magic, _, pg_sz, _, ws1, ws2, _, _ = struct.unpack_from(">8I", wal, 0)
    if magic not in (0x377F0682, 0x377F0683) or pg_sz != 4096:
        return

    frame_sz = 24 + pg_sz
    nframes = (len(wal) - 32) // frame_sz
    pending: list[tuple[int, bytes]] = []
    committed: dict[int, bytes] = {}
    final_pages = 0
    for i in range(nframes):
        off = 32 + i * frame_sz
        pgno, db_sz, fs1, fs2, _, _ = struct.unpack_from(">6I", wal, off)
        if (fs1, fs2) != (ws1, ws2) or pgno == 0:
            break
        pending.append((pgno, wal[off + 24 : off + 24 + pg_sz]))
        if db_sz > 0:
            for pno, pdata in pending:
                committed[pno] = pdata
            pending.clear()
            final_pages = db_sz

    if not committed:
        return
    with open(dst_path, "r+b") as out_f:
        for pno, pdata in committed.items():
            out_f.seek((pno - 1) * pg_sz)
            out_f.write(pdata)
        if final_pages > 0:
            out_f.truncate(final_pages * pg_sz)


class _ReadOnlySQLCipher:
    """Strict read-only SQLCipher 4 handle (WAL-compatible, never mutates WeChat DBs)."""

    def __init__(self, path: Path, key_hex: str) -> None:
        if not _HEX64_RE.fullmatch(key_hex):
            raise ValueError("Invalid 64-hex SQLCipher key")
        self._lib = _load_sqlcipher()
        self._ptr = C.c_void_p()
        rc = self._lib.sqlite3_open_v2(os.fsencode(path), C.byref(self._ptr), 1, None)  # SQLITE_OPEN_READONLY
        if rc != 0:
            self.close()
            raise RuntimeError(f"SQLCipher open failed (rc={rc})")
        try:
            karg = f"x'{key_hex}'".encode("ascii")
            if self._lib.sqlite3_key(self._ptr, karg, len(karg)) != 0:
                raise RuntimeError("SQLCipher sqlite3_key failed")
            self._lib.sqlite3_busy_timeout(self._ptr, 2000)
            self.query("PRAGMA cipher_compatibility=4; PRAGMA query_only=ON;")
        except BaseException:
            self.close()
            raise

    def query(self, sql: str) -> list[dict[str, str | None]]:
        rows: list[dict[str, str | None]] = []
        cb_type = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_int, C.POINTER(C.c_char_p), C.POINTER(C.c_char_p))

        def _collect(_: Any, ncols: int, vals: Any, names: Any) -> int:
            rows.append(
                {
                    names[i].decode("utf-8", "replace"): (
                        vals[i].decode("utf-8", "replace") if vals[i] is not None else None
                    )
                    for i in range(ncols)
                }
            )
            return 0

        cb = cb_type(_collect)
        rc = self._lib.sqlite3_exec(self._ptr, sql.encode("utf-8"), cb, None, None)
        if rc != 0:
            raise RuntimeError(f"SQLCipher query failed (rc={rc})")
        return rows

    def close(self) -> None:
        if self._ptr:
            self._lib.sqlite3_close(self._ptr)
            self._ptr = C.c_void_p()

    def __enter__(self) -> _ReadOnlySQLCipher:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def _parse_xml_safe(text: str) -> ET.Element | None:
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        return None
    starts = [p for p in (text.find("<msg"), text.find("<appmsg"), text.find("<recordinfo")) if p >= 0]
    if not starts:
        return None
    try:
        return ET.fromstring(text[min(starts) :])
    except ET.ParseError:
        return None


def parse_appmsg_text(body: str, depth: int = 0) -> str:
    """Extract readable text from WeChat type-49 XML messages (quotes, links, forwards)."""
    if depth > 3:
        return "[引用层级过深]"
    root = _parse_xml_safe(body)
    if root is None:
        return "[卡片消息]"
    app = root if root.tag == "appmsg" else root.find(".//appmsg")
    if app is None:
        return "[卡片消息]"

    def val(node: ET.Element, tag: str) -> str:
        return (node.findtext(tag) or "").strip()

    parts = list(dict.fromkeys(x for x in (val(app, "title"), val(app, "des")) if x))
    ref = app.find("refermsg")
    if ref is not None:
        r_type, r_content = val(ref, "type"), val(ref, "content")
        if r_type == "49":
            quoted = parse_appmsg_text(r_content, depth + 1)
        elif r_type == "1":
            quoted = r_content
        else:
            quoted = _TYPE_PLACEHOLDERS.get(int(r_type) if r_type.isdigit() else -1, "[引用消息]")
        if quoted:
            who = val(ref, "displayname")
            parts.append(f"[引用 {who + ': ' if who else ''}{quoted}]")
    url = val(app, "url")
    if url:
        parts.append(url)
    return "\n".join(parts) if parts else "[卡片消息]"


def decode_message_content(
    local_type: int,
    raw_bytes: bytes,
    *,
    sender_id: str | None = None,
) -> tuple[str, str | None]:
    """Decode raw/zstd WeChat 4.x message_content -> (text, extracted_group_sender_id)."""
    base_type = local_type & 0xFFFFFFFF
    data = decompress_zstd(raw_bytes) if raw_bytes else b""
    extracted_sender = sender_id

    if base_type == 1:
        text = data.decode("utf-8", "replace")
        # In group chats, payload is prefixed with '<sender_wxid>:\n<body>'
        if ":\n" in text:
            prefix, rest = text.split(":\n", 1)
            if prefix and len(prefix) <= 64 and " " not in prefix and "\n" not in prefix:
                extracted_sender = extracted_sender or prefix
                if extracted_sender == prefix:
                    text = rest
        return text, extracted_sender

    if base_type == 49:
        xml_str = data.decode("utf-8", "replace")
        if ":\n" in xml_str[:80]:
            prefix, rest = xml_str.split(":\n", 1)
            if prefix and len(prefix) <= 64 and " " not in prefix:
                extracted_sender = extracted_sender or prefix
                xml_str = rest
        return parse_appmsg_text(xml_str), extracted_sender

    return _TYPE_PLACEHOLDERS.get(base_type, f"[消息类型 {base_type}]"), extracted_sender


class WeChatDBReader:
    """Read-only SQLCipher 4 message & contact reader with WAL polling for Linux WeChat 4.x."""

    def __init__(self, data_dir: str = "/data") -> None:
        self._data_dir = Path(data_dir)
        self._keys_path = self._data_dir / "db_keys.json"
        self._keys_mtime: int = 0
        self._keys: dict[str, str] = {}
        self._db_root: Path | None = None
        self._self_wxid: str = ""
        self._wal_sig: tuple[tuple[str, int, int], ...] | None = None
        self._watermarks: dict[str, tuple[int, int]] = {}  # chat_id -> (create_time, local_id)
        self._seeded: bool = False
        self._snap_dir = Path(tempfile.gettempdir()) / f"wexel-db-snap-{os.getuid()}"
        self._snap_sigs: dict[str, tuple[tuple[int, int], tuple[int, int] | None]] = {}
        self._load_cached_keys()

    def _snapshot_path(self, root: Path, rel: str) -> Path:
        """Return a fresh, cached, WAL-overlaid read-only snapshot path under /tmp."""
        src = root / rel
        wal = Path(str(src) + "-wal")
        st_db = src.stat()
        st_wal = wal.stat() if wal.exists() else None
        sig = ((st_db.st_mtime_ns, st_db.st_size), (st_wal.st_mtime_ns, st_wal.st_size) if st_wal else None)

        self._snap_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self._snap_dir, 0o700)
        safe_name = rel.replace("/", "_")
        dst = self._snap_dir / safe_name
        if self._snap_sigs.get(rel) == sig and dst.exists():
            return dst

        tmp_dst = self._snap_dir / f".{safe_name}.tmp"
        overlay_committed_wal(src, wal, tmp_dst)
        os.chmod(tmp_dst, 0o600)
        tmp_dst.replace(dst)
        self._snap_sigs[rel] = sig
        return dst

    def _open_db(self, root: Path, rel: str) -> _ReadOnlySQLCipher:
        return _ReadOnlySQLCipher(self._snapshot_path(root, rel), self._keys[rel])

    @property
    def self_wxid(self) -> str:
        return self._self_wxid

    def _load_cached_keys(self) -> None:
        if not self._keys_path.exists():
            return
        try:
            mtime = self._keys_path.stat().st_mtime_ns
            if mtime == self._keys_mtime and self._keys:
                return
            data = json.loads(self._keys_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._keys = {
                    str(k): str(v) for k, v in data.items() if isinstance(v, str) and _HEX64_RE.fullmatch(v)
                }
                self._keys_mtime = mtime
        except Exception:
            pass

    def _save_cached_keys(self) -> None:
        try:
            tmp = self._keys_path.with_suffix(".tmp")
            old_umask = os.umask(0o077)
            try:
                tmp.write_text(json.dumps(self._keys, indent=2), encoding="utf-8")
                os.chmod(tmp, 0o600)
                tmp.replace(self._keys_path)
            finally:
                os.umask(old_umask)
        except OSError as exc:
            logger.warning("Failed to persist db_keys.json: %s", exc)

    def _discover_db_root(self) -> Path | None:
        base = self._data_dir / "home" / "xwechat_files"
        if not base.exists():
            return None
        roots = [p for p in base.glob("*/db_storage") if (p / "contact/contact.db").exists()]
        if not roots:
            return None
        # Pick the most recently active account directory
        roots.sort(key=lambda r: (r / "contact/contact.db").stat().st_mtime, reverse=True)
        root = roots[0]
        if root != self._db_root:
            self._db_root = root
            self._self_wxid = _ACCOUNT_SUFFIX_RE.sub("", root.parent.name)
            self._seeded = False
            self._watermarks.clear()
            self._wal_sig = None
        return root

    def _message_shard_rels(self, root: Path) -> list[str]:
        msg_dir = root / "message"
        if not msg_dir.exists():
            return []
        return sorted(
            f"message/{p.name}"
            for p in msg_dir.iterdir()
            if p.is_file() and _MSG_SHARD_RE.fullmatch(p.name)
        )

    def _required_rels(self, root: Path) -> list[str]:
        rels = ["contact/contact.db", "session/session.db"]
        rels.extend(self._message_shard_rels(root))
        return rels

    def _key_valid_for_file(self, path: Path, key_hex: str | None) -> bool:
        if not key_hex or not _HEX64_RE.fullmatch(key_hex) or not path.exists():
            return False
        try:
            page1 = path.read_bytes()[:4096]
        except OSError:
            return False
        return verify_page1_key(bytes.fromhex(key_hex), page1)

    def ensure_ready(self, *, wechat_pid: int | None = None) -> bool:
        """Ensure db_storage exists, libsqlcipher is available, and keys are verified."""
        try:
            _load_sqlcipher()
        except Exception:
            return False

        root = self._discover_db_root()
        if root is None:
            return False

        self._load_cached_keys()
        required = self._required_rels(root)
        missing = [rel for rel in required if not self._key_valid_for_file(root / rel, self._keys.get(rel))]
        if missing:
            extracted = extract_keys_from_wechat_mem(root, missing, wechat_pid=wechat_pid)
            if extracted:
                self._keys.update(extracted)
                self._save_cached_keys()
                logger.info("Recovered verified SQLCipher keys for %d DBs", len(extracted))
            missing = [rel for rel in required if not self._key_valid_for_file(root / rel, self._keys.get(rel))]
        return len(missing) == 0 and any(r.startswith("message/") for r in required)

    def _load_contacts(self, root: Path) -> dict[str, dict[str, str]]:
        with self._open_db(root, "contact/contact.db") as db:
            rows = db.query("SELECT username, nick_name, remark FROM contact")
        contacts: dict[str, dict[str, str]] = {}
        for r in rows:
            uname = (r.get("username") or "").strip()
            if not uname:
                continue
            nick = (r.get("nick_name") or "").strip()
            remark = (r.get("remark") or "").strip()
            contacts[uname] = {
                "username": uname,
                "nick_name": nick,
                "remark": remark,
                "display": remark or nick or uname,
            }
        contacts.setdefault(
            "filehelper",
            {"username": "filehelper", "nick_name": "文件传输助手", "remark": "", "display": "文件传输助手"},
        )
        return contacts

    def list_chats(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.ensure_ready() or self._db_root is None:
            raise RuntimeError("db_not_ready")
        root = self._db_root
        contacts = self._load_contacts(root)
        with self._open_db(root, "session/session.db") as db:
            rows = db.query(
                f"SELECT username, unread_count, summary, last_timestamp "
                f"FROM SessionTable ORDER BY sort_timestamp DESC LIMIT {max(1, min(limit, 200))}"
            )
        chats: list[dict[str, Any]] = []
        for r in rows:
            uname = (r.get("username") or "").strip()
            if not uname:
                continue
            info = contacts.get(uname, {})
            unread_cnt = int(r.get("unread_count") or 0)
            chats.append(
                {
                    "chat_id": uname,
                    "title": info.get("display") or uname,
                    "nick_name": info.get("nick_name", ""),
                    "remark": info.get("remark", ""),
                    "preview": (r.get("summary") or "").strip(),
                    "unread_count": unread_cnt,
                    "unread": unread_cnt > 0,
                    "timestamp": int(r.get("last_timestamp") or 0),
                }
            )
        return chats

    def resolve_chat(self, target: str) -> tuple[str, str] | None:
        """Resolve a user-supplied target (wxid, @chatroom, remark, nick_name) -> (chat_id, display_name)."""
        if not self.ensure_ready() or self._db_root is None:
            return None
        contacts = self._load_contacts(self._db_root)
        t = target.strip()
        if not t:
            return None
        if t in contacts:
            return t, contacts[t]["display"]
        # Exact remark match first, then exact nick_name, then normalized titles_match
        for info in contacts.values():
            if info["remark"] and info["remark"] == t:
                return info["username"], info["display"]
        for info in contacts.values():
            if info["nick_name"] and info["nick_name"] == t:
                return info["username"], info["display"]
        for info in contacts.values():
            if (info["remark"] and titles_match(t, info["remark"])) or (
                info["nick_name"] and titles_match(t, info["nick_name"])
            ):
                return info["username"], info["display"]
        return None

    def read_messages(self, target: str, limit: int = 20) -> dict[str, Any]:
        if not self.ensure_ready() or self._db_root is None:
            raise RuntimeError("db_not_ready")
        root = self._db_root
        resolved = self.resolve_chat(target)
        if resolved is None:
            raise LookupError(f"Chat not found in local DB: {target}")
        chat_id, display_name = resolved
        contacts = self._load_contacts(root)
        table = "Msg_" + hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        if not _MSG_TABLE_RE.fullmatch(table):
            raise ValueError("Invalid message table hash")

        items: list[dict[str, Any]] = []
        cap = max(1, min(limit, 200))
        for rel in self._message_shard_rels(root):
            with self._open_db(root, rel) as db:
                exists = db.query(f"SELECT 1 FROM sqlite_master WHERE type='table' AND name='{table}'")
                if not exists:
                    continue
                sender_map = {
                    str(r["rowid"]): (r.get("user_name") or "")
                    for r in db.query("SELECT rowid, user_name FROM Name2Id")
                }
                rows = db.query(
                    f'SELECT local_id, server_id, local_type, create_time, real_sender_id, '
                    f'hex(message_content) AS body_hex FROM "{table}" '
                    f"ORDER BY create_time DESC, local_id DESC LIMIT {cap}"
                )
                for row in rows:
                    raw = bytes.fromhex(row.get("body_hex") or "")
                    raw_sender = sender_map.get(str(row.get("real_sender_id") or ""))
                    local_type = int(row.get("local_type") or 0)
                    text, sender_id = decode_message_content(local_type, raw, sender_id=raw_sender or None)
                    side = "outgoing" if sender_id == self._self_wxid else "incoming"
                    sender_name = contacts.get(sender_id or "", {}).get("display") or sender_id or ""
                    base_type = local_type & 0xFFFFFFFF
                    item: dict[str, Any] = {
                        "local_id": int(row.get("local_id") or 0),
                        "server_id": int(row.get("server_id") or 0),
                        "timestamp": int(row.get("create_time") or 0),
                        "side": side,
                        "sender_id": sender_id or "",
                        "sender": sender_name,
                        "type": base_type,
                        "text": text,
                    }
                    if base_type == 3:
                        item["media"] = {"kind": "image", "url": f"/v1/media/{chat_id}/{item['local_id']}"}
                    items.append(item)

        items.sort(key=lambda m: (m["timestamp"], m["local_id"]))
        return {
            "chat": display_name,
            "chat_id": chat_id,
            "source": "db",
            "messages": items[-cap:],
        }

    def _compute_wal_signature(self, root: Path) -> tuple[tuple[str, int, int], ...]:
        sig: list[tuple[str, int, int]] = []
        for rel in self._message_shard_rels(root):
            for suffix in ("", "-wal"):
                p = root / (rel + suffix)
                if p.exists():
                    st = p.stat()
                    sig.append((rel + suffix, st.st_mtime_ns, st.st_size))
        return tuple(sig)

    def poll_new_incoming(self) -> list[dict[str, Any]]:
        """Watch message DB WAL files and return newly arrived incoming messages since last watermark."""
        if not self.ensure_ready() or self._db_root is None:
            return []
        root = self._db_root
        sig = self._compute_wal_signature(root)
        if self._seeded and sig == self._wal_sig:
            return []
        self._wal_sig = sig

        contacts = self._load_contacts(root)
        # Build hash -> chat_id map from contacts + SessionTable
        hash_to_chat: dict[str, str] = {}
        for uname in contacts:
            hash_to_chat["Msg_" + hashlib.md5(uname.encode("utf-8")).hexdigest()] = uname
        try:
            with self._open_db(root, "session/session.db") as sdb:
                for r in sdb.query("SELECT username FROM SessionTable"):
                    u = (r.get("username") or "").strip()
                    if u:
                        hash_to_chat.setdefault("Msg_" + hashlib.md5(u.encode("utf-8")).hexdigest(), u)
        except Exception:
            pass

        emitted: list[dict[str, Any]] = []
        for rel in self._message_shard_rels(root):
            with self._open_db(root, rel) as db:
                sender_map = {
                    str(r["rowid"]): (r.get("user_name") or "")
                    for r in db.query("SELECT rowid, user_name FROM Name2Id")
                }
                for uname in sender_map.values():
                    if uname:
                        hash_to_chat.setdefault("Msg_" + hashlib.md5(uname.encode("utf-8")).hexdigest(), uname)

                tables = [
                    r["name"]
                    for r in db.query("SELECT name FROM sqlite_master WHERE type='table' AND name GLOB 'Msg_*'")
                    if r.get("name") and _MSG_TABLE_RE.fullmatch(r["name"])
                ]
                for table in tables:
                    chat_id = hash_to_chat.get(table, table)
                    wm = self._watermarks.get(table)
                    if not self._seeded or wm is None:
                        top = db.query(
                            f'SELECT create_time, local_id FROM "{table}" '
                            f"ORDER BY create_time DESC, local_id DESC LIMIT 1"
                        )
                        if top:
                            self._watermarks[table] = (
                                int(top[0].get("create_time") or 0),
                                int(top[0].get("local_id") or 0),
                            )
                        else:
                            self._watermarks[table] = (0, 0)
                        continue

                    last_ts, last_lid = wm
                    rows = db.query(
                        f'SELECT local_id, server_id, local_type, create_time, real_sender_id, '
                        f'hex(message_content) AS body_hex FROM "{table}" '
                        f"WHERE (create_time > {last_ts}) OR (create_time = {last_ts} AND local_id > {last_lid}) "
                        f"ORDER BY create_time ASC, local_id ASC LIMIT 50"
                    )
                    for row in rows:
                        ts = int(row.get("create_time") or 0)
                        lid = int(row.get("local_id") or 0)
                        self._watermarks[table] = (ts, lid)

                        raw = bytes.fromhex(row.get("body_hex") or "")
                        raw_sender = sender_map.get(str(row.get("real_sender_id") or ""))
                        local_type = int(row.get("local_type") or 0)
                        text, sender_id = decode_message_content(local_type, raw, sender_id=raw_sender or None)
                        if sender_id == self._self_wxid:
                            continue
                        chat_name = contacts.get(chat_id, {}).get("display") or chat_id
                        sender_name = contacts.get(sender_id or "", {}).get("display") or sender_id or chat_name
                        base_type = local_type & 0xFFFFFFFF
                        event_payload: dict[str, Any] = {
                            "chat": chat_name,
                            "chat_id": chat_id,
                            "sender_id": sender_id or "",
                            "sender": sender_name,
                            "local_id": lid,
                            "server_id": int(row.get("server_id") or 0),
                            "timestamp": ts,
                            "msg_type": base_type,
                            "text": text,
                            "source": "db",
                        }
                        if base_type == 3:
                            event_payload["media"] = {"kind": "image", "url": f"/v1/media/{chat_id}/{lid}"}
                        emitted.append(event_payload)

        self._seeded = True
        return emitted

    def latest_outgoing_marker(self, chat_id: str) -> tuple[int, int]:
        """Return (create_time, local_id) of the newest outgoing message in chat_id, or (0, 0)."""
        if not self.ensure_ready() or self._db_root is None or not chat_id:
            return (0, 0)
        root = self._db_root
        table = "Msg_" + hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        if not _MSG_TABLE_RE.fullmatch(table):
            return (0, 0)

        best = (0, 0)
        for rel in self._message_shard_rels(root):
            try:
                with self._open_db(root, rel) as db:
                    if not db.query(f"SELECT 1 FROM sqlite_master WHERE type='table' AND name='{table}'"):
                        continue
                    sender_map = {
                        str(r["rowid"]): (r.get("user_name") or "")
                        for r in db.query("SELECT rowid, user_name FROM Name2Id")
                    }
                    rows = db.query(
                        f'SELECT local_id, create_time, real_sender_id FROM "{table}" '
                        f"ORDER BY create_time DESC, local_id DESC LIMIT 10"
                    )
                    for row in rows:
                        sender = sender_map.get(str(row.get("real_sender_id") or ""))
                        if sender == self._self_wxid:
                            marker = (int(row.get("create_time") or 0), int(row.get("local_id") or 0))
                            if marker > best:
                                best = marker
                            break
            except Exception as exc:
                logger.debug("latest_outgoing_marker skipped shard %s: %s", rel, exc)
        return best

    def get_image_media(self, target: str, local_id: int) -> tuple[str, bytes, str] | None:
        """Locate and decode the image attachment for (target, local_id)."""
        if not self.ensure_ready() or self._db_root is None:
            raise RuntimeError("db_not_ready")
        root = self._db_root
        resolved = self.resolve_chat(target)
        chat_id = resolved[0] if resolved is not None else target.strip()
        table = "Msg_" + hashlib.md5(chat_id.encode("utf-8")).hexdigest()
        if not _MSG_TABLE_RE.fullmatch(table):
            return None

        for rel in self._message_shard_rels(root):
            with self._open_db(root, rel) as db:
                if not db.query(f"SELECT 1 FROM sqlite_master WHERE type='table' AND name='{table}'"):
                    continue
                cols = {r["name"] for r in db.query(f'PRAGMA table_info("{table}")')}
                packed_sel = ", hex(packed_info_data) AS packed_hex" if "packed_info_data" in cols else ""
                rows = db.query(
                    f'SELECT hex(message_content) AS body_hex{packed_sel} '
                    f'FROM "{table}" WHERE local_id = {int(local_id)} LIMIT 1'
                )
                if not rows:
                    continue
                body = decompress_zstd(bytes.fromhex(rows[0].get("body_hex") or ""))
                packed = bytes.fromhex(rows[0].get("packed_hex") or "")
                return locate_and_decode_image(root, self._data_dir, chat_id, body, packed)
        return None
