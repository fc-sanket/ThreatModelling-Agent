#!/usr/bin/env bash
# Build every agent image. Run from the project root.
set -euo pipefail

PREFIX="${AGENT_IMAGE_PREFIX:-fc-tm}"

for agent in ingest decompose stride blindspot validation report scoring; do
  echo "==> building ${PREFIX}-${agent}"
  docker build -q -f "agents/${agent}_agent/Dockerfile" -t "${PREFIX}-${agent}:latest" .
done

echo "==> building orchestrator and api"
docker build -q -f orchestrator/Dockerfile -t "${PREFIX}-orchestrator:latest" .
docker build -q -f Dockerfile.api -t "${PREFIX}-api:latest" .

echo "All images built."
