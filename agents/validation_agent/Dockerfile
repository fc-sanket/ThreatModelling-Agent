FROM python:3.11-slim

WORKDIR /app

COPY requirements-common.txt ./
RUN pip install --no-cache-dir -r requirements-common.txt

COPY shared/ ./shared/
COPY agents/__init__.py agents/base_agent.py ./agents/
COPY agents/validation_agent/ ./agents/validation_agent/

ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app

CMD ["python", "agents/validation_agent/agent.py"]
