FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml requirements-lock.txt README.md ./
COPY src/ ./src/
COPY rules/ ./rules/
COPY filedna.py ./

RUN pip install --no-cache-dir -r requirements-lock.txt

EXPOSE 8000

CMD ["python", "filedna.py", "dashboard"]
