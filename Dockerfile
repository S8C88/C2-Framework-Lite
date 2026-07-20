# Stage 1: Build dependencies (gcc, libffi-dev needed for cryptography)
FROM python:3.11-slim AS builder

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        gcc \
        libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Stage 2: Runtime image
FROM python:3.11-slim

LABEL org="Sideways 8 Creations"
LABEL description="C2-Framework-Lite — Minimal Command & Control Framework"
LABEL version="1.0.0"

WORKDIR /app

# Create non-root user
RUN addgroup --system s8c88 && adduser --system --ingroup s8c88 s8c88

# Copy installed packages from builder (includes cryptography)
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages

# Copy application files
COPY c2_server.py c2_agent.py .

# Switch to non-root user
USER s8c88

# C2 listener port
EXPOSE 4443

# Health check — verify the listener is accepting connections on port 4443
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD python -c "import socket; s=socket.socket(); s.settimeout(5); s.connect(('localhost',4443)); s.close()" || exit 1

ENTRYPOINT ["python", "c2_server.py"]
