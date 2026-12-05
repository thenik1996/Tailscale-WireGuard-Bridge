FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:${PATH}" \
    CONFIG_DIR="/config" \
    WG_INTERFACE="wg0" \
    APP_PORT="8080"

# Base system packages and Tailscale official repository
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      gnupg \
      wireguard-tools \
      iptables \
      iproute2 \
      iputils-ping \
      procps \
      ethtool \
      openresolv \
      python3 \
      python3-pip \
      python3-venv && \
    mkdir -p --mode=0755 /usr/share/keyrings && \
    curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.noarmor.gpg \
      -o /usr/share/keyrings/tailscale-archive-keyring.gpg && \
    curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.tailscale-keyring.list \
      -o /etc/apt/sources.list.d/tailscale.list && \
    apt-get update && \
    apt-get install -y --no-install-recommends tailscale && \
    apt-get purge -y --auto-remove gnupg && \
    rm -rf /var/lib/apt/lists/*

# Container/LXC resilience patches inspired by TailGuard:
# 1. Only write net.ipv4.conf.all.src_valid_mark=1 in wg-quick if not already 1
# 2. Prevent resolvconf service restart errors inside slim containers
RUN if [ -f /usr/bin/wg-quick ]; then \
      sed -i 's|\[\[ $proto == -4 \]\] && cmd sysctl -q net\.ipv4\.conf\.all\.src_valid_mark=1|[[ $proto == -4 ]] \&\& [[ $(sysctl -n net.ipv4.conf.all.src_valid_mark 2>/dev/null) != 1 ]] \&\& cmd sysctl -q net.ipv4.conf.all.src_valid_mark=1|' /usr/bin/wg-quick; \
    fi && \
    if [ -f /usr/sbin/resolvconf ]; then \
      sed -i 's|^RESTARTCMD=$|RESTARTCMD="true"|' /usr/sbin/resolvconf || true; \
    fi

# Prepare persistent /config storage and map /var/lib/tailscale -> /config/tailscale
RUN mkdir -p /config/tailscale /var/run/tailscale /var/log && \
    rm -rf /var/lib/tailscale && \
    ln -s /config/tailscale /var/lib/tailscale

WORKDIR /opt/ts-wg-bridge

# Install Python dependencies inside an isolated virtualenv (PEP 668 compliant)
COPY requirements.txt ./
RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir --upgrade pip && \
    /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

COPY VERSION ./
COPY app ./app
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${APP_PORT:-8080}/api/health" || exit 1

ENTRYPOINT ["/entrypoint.sh"]
