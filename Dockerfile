FROM python:3.11-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SHIELD_POLICY_PATH=/app/policies/default.yaml \
    SHIELD_AUDIT_LOG=/app/logs/audit.jsonl

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY policies ./policies
COPY shield ./shield
COPY benchmarks ./benchmarks

RUN useradd -r -u 10001 shield && mkdir -p /app/logs && chown -R shield:shield /app
USER shield

EXPOSE 8080
CMD ["uvicorn", "shield.app:app", "--host", "0.0.0.0", "--port", "8080"]
