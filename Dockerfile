FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    FILEDNA_HOST=0.0.0.0 \
    FILEDNA_PORT=8000 \
    FILEDNA_NO_BROWSER=1

COPY pyproject.toml requirements-lock.txt README.md ./
COPY src/ ./src/
COPY rules/ ./rules/
COPY filedna.py ./

RUN pip install --no-cache-dir -r requirements-lock.txt && \
    pip install --no-cache-dir --no-deps .

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["filedna", "dashboard", "--host", "0.0.0.0", "--port", "8000", "--no-browser"]
