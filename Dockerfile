FROM python:3.11-slim

WORKDIR /app

ENV OAUTH_DATA_DIR=/data \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && mkdir -p /data

EXPOSE 8000

CMD ["keigen-mcp"]
