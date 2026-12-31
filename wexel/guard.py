from __future__ import annotations

import re
import time
import unicodedata
from collections import deque
from typing import Callable, Iterable

_GROUP_COUNT_RE = re.compile(r"\s*[\(（]\s*\d+\s*[\)）]\s*$")
_WHITESPACE_RE = re.compile(r"\s+")
_ELLIPSIS_SUFFIXES = ("...", "…", "··")


class GuardError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _strip_emojis(text: str) -> str:
    """Remove Unicode emoji/symbol/format chars (e.g. '🍥', ZWJ, VS16) that OCR skips."""
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) not in ("So", "Sk", "Cf")
    )
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def normalize_title(raw: str) -> str:
    """Primary canonical form of a WeChat contact or group title."""
    base = _WHITESPACE_RE.sub(" ", _GROUP_COUNT_RE.sub("", raw.strip())).strip()
    stripped = _strip_emojis(base)
    return stripped if stripped else base


def title_variants(raw: str) -> frozenset[str]:
    """Return canonical title forms handling both skipped emojis (🍥) and NFKC enclosed chars (🉐->得)."""
    base = _WHITESPACE_RE.sub(" ", _GROUP_COUNT_RE.sub("", raw.strip())).strip()
    if not base:
        return frozenset()
    variants = {
        _strip_emojis(base),
        _strip_emojis(unicodedata.normalize("NFKC", base)),
    }
    variants.discard("")
    return frozenset(variants) if variants else frozenset({base})


def titles_match(expected: str, actual: str) -> bool:
    """Return True if actual OCR chat header strictly matches expected target.

    Handles trailing group member counts like '(5)', emoji stripping / NFKC
    enclosed symbols, and WeChat UI ellipsis truncation (>= 4 prefix chars).
    """
    exp_vars = title_variants(expected)
    act_vars = title_variants(actual)
    if not exp_vars or not act_vars:
        return False
    if exp_vars & act_vars:
        return True
    for act in act_vars:
        for suffix in _ELLIPSIS_SUFFIXES:
            if act.endswith(suffix):
                prefix = act[: -len(suffix)].strip()
                if len(prefix) >= 4 and any(exp.startswith(prefix) for exp in exp_vars):
                    return True
    return False


class SendGuard:
    """First-class safety guardrails: allowlist, rate limit, and header OCR check."""

    def __init__(
        self,
        allowlist: Iterable[str],
        allow_all_unsafe: bool = False,
        rate_limit_per_min: int = 12,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._allowlist_raw = tuple(t.strip() for t in allowlist if t.strip())
        self._allowlist_norm = frozenset(
            v for t in self._allowlist_raw for v in title_variants(t)
        )
        self._allow_all_unsafe = allow_all_unsafe
        self._rate_limit_per_min = max(1, rate_limit_per_min)
        self._clock = clock
        self._sent_timestamps: deque[float] = deque()

    @property
    def allowlist(self) -> tuple[str, ...]:
        return self._allowlist_raw

    @property
    def allow_all_unsafe(self) -> bool:
        return self._allow_all_unsafe

    def check_target(self, target: str) -> None:
        variants = title_variants(target)
        if not variants:
            raise GuardError("empty_target", "Target contact/group name cannot be empty.", 400)
        if self._allow_all_unsafe:
            return
        if not (variants & self._allowlist_norm):
            raise GuardError(
                "target_not_allowed",
                f"Target '{target}' is not in WEXEL_ALLOWLIST. Add it to WEXEL_ALLOWLIST before sending.",
                403,
            )

    def _prune_window(self, now: float) -> None:
        cutoff = now - 60.0
        while self._sent_timestamps and self._sent_timestamps[0] <= cutoff:
            self._sent_timestamps.popleft()

    def check_rate_limit(self) -> None:
        now = self._clock()
        self._prune_window(now)
        if len(self._sent_timestamps) >= self._rate_limit_per_min:
            retry_after = max(1, int(60.0 - (now - self._sent_timestamps[0])))
            raise GuardError(
                "rate_limited",
                f"Rate limit exceeded ({self._rate_limit_per_min}/min). Retry in ~{retry_after}s.",
                429,
            )

    def record_send(self) -> None:
        now = self._clock()
        self._prune_window(now)
        self._sent_timestamps.append(now)

    def verify_header(self, expected_target: str, actual_header: str) -> None:
        if not titles_match(expected_target, actual_header):
            raise GuardError(
                "header_mismatch",
                f"Refused to send: expected active chat '{expected_target}', "
                f"but OCR read header '{actual_header}'.",
                409,
            )
