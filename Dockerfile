# syntax=docker/dockerfile:1.7
FROM ubuntu:24.04

ARG TARGETARCH
ARG WECHAT_DEB_URL=""

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=zh_CN.UTF-8 \
    LC_ALL=zh_CN.UTF-8 \
    TZ=Asia/Shanghai \
    DISPLAY=:99 \
    QT_QPA_PLATFORM=xcb \
    QT_SCALE_FACTOR=1 \
    QT_AUTO_SCREEN_SCALE_FACTOR=0 \
    WEXEL_SCREEN_WIDTH=1280 \
    WEXEL_SCREEN_HEIGHT=800 \
    PYTHONUNBUFFERED=1

# 1. Virtual display, desktop glue, fonts, X11 automation tools, noVNC, and WeChat 4.x runtime libs
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    locales \
    tzdata \
    dbus \
    dbus-x11 \
    supervisor \
    xvfb \
    openbox \
    x11vnc \
    novnc \
    websockify \
    xdotool \
    xclip \
    wmctrl \
    x11-utils \
    scrot \
    fonts-noto-cjk \
    fonts-noto-color-emoji \
    libatomic1 \
    libgl1 \
    libegl1 \
    libgles2 \
    libgl1-mesa-dri \
    libopengl0 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libnss3 \
    libpulse0 \
    libasound2t64 \
    libwayland-client0 \
    libwayland-cursor0 \
    libwayland-egl1 \
    libgtk-3-0t64 \
    libgdk-pixbuf-2.0-0 \
    libatk1.0-0t64 \
    libatk-bridge2.0-0t64 \
    libcups2t64 \
    libpango-1.0-0 \
    libcairo2 \
    libxkbcommon0 \
    libxkbcommon-x11-0 \
    libxcb-icccm4 \
    libxcb-image0 \
    libxcb-keysyms1 \
    libxcb-randr0 \
    libxcb-render-util0 \
    libxcb-shape0 \
    libxcb-xfixes0 \
    libxcb-xinerama0 \
    libxcb-cursor0 \
    libxcb-glx0 \
    libxcomposite1 \
    libxdamage1 \
    libxrandr2 \
    libxtst6 \
    libxi6 \
    libsm6 \
    libice6 \
    libgomp1 \
    libsqlcipher1 \
    libzstd1 \
    python3 \
    python3-pip \
    python3-venv \
    && locale-gen zh_CN.UTF-8 en_US.UTF-8 \
    && ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone \
    && rm -rf /var/lib/apt/lists/*

# 2. Fetch & install official Linux WeChat 4.x .deb at build time (never bundled in Git)
RUN set -eux; \
    ARCH="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    if [ -n "${WECHAT_DEB_URL:-}" ]; then \
        URL="$WECHAT_DEB_URL"; \
    elif [ "$ARCH" = "arm64" ]; then \
        URL="https://dldir1v6.qq.com/weixin/Universal/Linux/WeChatLinux_arm64.deb"; \
    else \
        URL="https://dldir1v6.qq.com/weixin/Universal/Linux/WeChatLinux_x86_64.deb"; \
    fi; \
    curl -fL --retry 3 --retry-delay 2 -o /tmp/wechat.deb "$URL"; \
    apt-get update; \
    apt-get install -y --no-install-recommends /tmp/wechat.deb || (apt-get -yf install --no-install-recommends); \
    rm -rf /tmp/wechat.deb /var/lib/apt/lists/*

# 3. Create non-root runtime user with persistent HOME under /data/home
RUN useradd -m -s /bin/bash -u 10001 -d /data/home wexel \
    && mkdir -p /data/home /opt/wexel /tmp/runtime-wexel /var/log/supervisor \
    && chown -R wexel:wexel /data /opt/wexel /tmp/runtime-wexel

# 4. Install Python dependencies in a cache-friendly layer (with RapidOCR warm-up)
WORKDIR /opt/wexel
RUN python3 -m venv /opt/wexel/.venv
ENV PATH="/opt/wexel/.venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE ./
RUN mkdir -p wexel && touch wexel/__init__.py \
    && pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir ".[dev]" \
    && python -c "from rapidocr_onnxruntime import RapidOCR; RapidOCR()"

# 5. Copy Wexel application source and container glue configs
COPY wexel ./wexel
RUN rm -rf build *.egg-info && pip install --no-cache-dir --no-deps --force-reinstall .

COPY docker/entrypoint.sh /usr/local/bin/wexel-entrypoint
COPY docker/supervisord.conf /etc/supervisor/conf.d/wexel.conf
COPY docker/openbox-rc.xml /etc/xdg/openbox/wexel-rc.xml
RUN chmod +x /usr/local/bin/wexel-entrypoint

VOLUME ["/data"]
EXPOSE 8787 6080

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/health || exit 1

ENTRYPOINT ["/usr/local/bin/wexel-entrypoint"]
