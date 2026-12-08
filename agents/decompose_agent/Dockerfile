FROM python:3.11-slim

WORKDIR /app

COPY requirements-common.txt ./
RUN pip install --no-cache-dir -r requirements-common.txt

COPY shared/ ./shared/
COPY agents/__init__.py agents/base_agent.py ./agents/
COPY agents/decompose_agent/ ./agents/decompose_agent/

ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

CMD ["python", "agents/decompose_agent/agent.py"]
