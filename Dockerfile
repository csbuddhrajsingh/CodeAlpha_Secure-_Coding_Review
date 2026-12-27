# Hardened multi-stage Docker image for SentinelAudit (non-root execution)
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SEMGREP_SEND_METRICS=off \
    XDG_CONFIG_HOME=/tmp \
    SEMGREP_SETTINGS_FILE=/tmp/semgrep_settings.yml

# Create unprivileged application user
RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid sentinel --create-home --shell /usr/sbin/nologin sentinel

WORKDIR /app

# Install dependencies first for layer caching
COPY requirements.txt ./
RUN pip install --upgrade pip \
    && pip install -r requirements.txt gunicorn

# Copy application source (never copy local secrets or runtime DB)
COPY app.py config.py ./
COPY auth ./auth
COPY database ./database
COPY reports ./reports
COPY scanner ./scanner
COPY static ./static
COPY templates ./templates
COPY utils ./utils

RUN mkdir -p /app/instance/uploads /app/instance/reports \
    && chown -R sentinel:sentinel /app \
    && chmod 700 /app/instance /app/instance/uploads /app/instance/reports

USER sentinel

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

CMD ["gunicorn", "-w", "2", "--threads", "4", "-b", "0.0.0.0:5000", "--timeout", "120", "app:create_app('production')"]
