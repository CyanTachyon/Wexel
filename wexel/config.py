from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="WEXEL_",
        env_file=".env",
        extra="ignore",
    )

    api_token: str = ""
    allowlist: str = "文件传输助手"
    allow_all_unsafe: bool = False
    rate_limit_per_min: int = 12
    poll_interval: float = 2.5
    webhook_url: str = ""

    display: str = ":99"
    screen_width: int = 1280
    screen_height: int = 800
    data_dir: str = "/data"
    read_backend: str = "auto"  # "auto" (SQLCipher DB -> OCR fallback) | "db" | "ocr"
    auto_click_login: bool = True
    enable_mcp: bool = True
    ocr_min_score: float = 0.55

    # Calibrated WeChat Linux 4.1 layout metrics at 1280x800 (96 DPI), relative to main window
    layout_topbar_h: int = 33
    layout_nav_w: int = 61
    layout_sidebar_w: int = 240
    layout_header_h: int = 80
    layout_input_h: int = 141

    @property
    def allowed_targets(self) -> tuple[str, ...]:
        return tuple(
            item.strip()
            for item in self.allowlist.replace("，", ",").split(",")
            if item.strip()
        )
