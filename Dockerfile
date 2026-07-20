FROM python:3.11-slim as builder
RUN apt-get update && apt-get install -y --no-install-recommends gcc libffi-dev python3-dev && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.11-slim
LABEL org="Sideways 8 Creations"
WORKDIR /app
RUN addgroup --system s8c88 && adduser --system --ingroup s8c88 s8c88
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --chown=s8c88:s8c88 c2_server.py c2_agent.py .
EXPOSE 4443
USER s8c88
ENTRYPOINT ["python", "c2_server.py"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 CMD python -c "import socket; s=socket.socket(); s.settimeout(2); s.connect(('localhost',4443)); s.close()" || exit 1
