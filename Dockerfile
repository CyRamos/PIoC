# PIoC - Coolify deployment image (mirrors the Render start command: Streamlit GUI only)
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app \
    CTI_REQUIRE_AUTH=true \
    CTI_DEBUG=false \
    CTI_LOG_LEVEL=INFO \
    DATABASE_URL=sqlite:////app/data/cti_database.db

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash pioc

COPY requirements/requirements.txt /app/requirements.txt
RUN pip install -r /app/requirements.txt

COPY . /app/
RUN mkdir -p /app/data /app/exports /app/temp /app/uploads \
    && chown -R pioc:pioc /app

USER pioc
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8501/_stcore/health || exit 1

CMD ["python", "-m", "streamlit", "run", "src/pioc/gui_app.py", \
     "--server.port", "8501", "--server.address", "0.0.0.0", \
     "--server.headless", "true", "--browser.gatherUsageStats", "false"]
