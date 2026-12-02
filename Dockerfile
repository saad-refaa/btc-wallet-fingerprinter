# BTC-Forensics-Engine v3.4 - Container image
FROM python:3.12-slim

LABEL org.opencontainers.image.title="btc-forensics-engine" \
      org.opencontainers.image.version="3.2" \
      org.opencontainers.image.description="Maximum-accuracy Bitcoin wallet attribution & reverse engineering framework"

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TZ=UTC

WORKDIR /opt/btc-forensics

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY fingerprinter.py gui.py __main__.py pyproject.toml ./

RUN python -c "import fingerprinter; print('engine import OK')"

# Web API port
EXPOSE 8080

# Default: run the FastAPI web API
CMD ["python", "-m", "uvicorn", "fingerprinter:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]