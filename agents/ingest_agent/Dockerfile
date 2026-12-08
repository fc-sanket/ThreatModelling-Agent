FROM python:3.11-slim

WORKDIR /app

COPY requirements-common.txt ./
RUN pip install --no-cache-dir -r requirements-common.txt

COPY shared/ ./shared/
COPY agents/__init__.py agents/base_agent.py ./agents/
COPY agents/ingest_agent/ ./agents/ingest_agent/

ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

CMD ["python", "agents/ingest_agent/agent.py"]
