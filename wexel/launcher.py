"""Zero-privilege WeChat child-process launcher and SQLCipher key-cache watcher.

Linux kernels with Yama ptrace_scope=1 (e.g. Arch, Ubuntu, Fedora) block sibling
processes from reading /proc/<pid>/mem without CAP_SYS_PTRACE, but natively allow
a parent process to inspect its own direct child with zero elevated capabilities.

Running WeChat under this lightweight launcher lets Wexel recover verified
SQLCipher 4 keys to /data/db_keys.json (0600) on any Linux host without SYS_PTRACE,
while keeping wexel-gateway independently restartable.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import time

from wexel.config import Settings
from wexel.db import WeChatDBReader

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [wexel.launcher] %(message)s")
logger = logging.getLogger("wexel.launcher")


def main() -> int:
    settings = Settings()
    wechat_bin = os.environ.get("WEXEL_WECHAT_BIN", "/usr/bin/wechat")
    proc = subprocess.Popen([wechat_bin])
    logger.info("Spawned WeChat (pid=%d)", proc.pid)

    def _forward_signal(signum: int, _frame: object) -> None:
        if proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _forward_signal)
    signal.signal(signal.SIGINT, _forward_signal)

    reader = WeChatDBReader(data_dir=settings.data_dir)
    watch_db = settings.read_backend.lower() != "ocr"
    last_check = 0.0

    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                return rc
            now = time.monotonic()
            if watch_db and (now - last_check) >= 4.0:
                last_check = now
                try:
                    reader.ensure_ready(wechat_pid=proc.pid)
                except Exception as exc:
                    logger.debug("Key sync pass skipped: %s", exc)
            time.sleep(0.5)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
