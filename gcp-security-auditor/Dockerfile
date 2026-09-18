FROM python:3.11-slim

# Non-root user for security best practice
RUN groupadd -r auditor && useradd -r -g auditor auditor

WORKDIR /app

# Install dependencies first (layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY auditor/ ./auditor/
COPY config/  ./config/

# Output directory (will be bind-mounted)
RUN mkdir -p /app/reports && chown auditor:auditor /app/reports

# Keys directory — SA key JSON mounted at runtime, never baked in
RUN mkdir -p /app/keys && chown auditor:auditor /app/keys

USER auditor

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AUDIT_OUTPUT_DIR=/app/reports

ENTRYPOINT ["python", "-m", "auditor.main"]
CMD ["--format", "both"]