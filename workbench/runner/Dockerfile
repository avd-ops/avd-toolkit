# avd-swarm alert-job Container Apps Job image (ADR 0082 Phase 2).
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
#
# Hardened 2-stage distroless build matching buddy/Dockerfile and spikes/s1a/agent_api/Dockerfile:
# - Stage 1 installs pinned pyyaml==6.0.2 into /opt/pydeps and stages read-only runtime modules.
# - Stage 2 runs on shell-less distroless python3-debian13:nonroot (UID 65532) with root-owned read-only /app.

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS builder

WORKDIR /app

RUN pip install --no-cache-dir --target /opt/pydeps pyyaml==6.0.2

COPY governance/ /app/governance/
COPY contracts/ /app/contracts/
COPY catalog/ /app/catalog/
COPY runbooks/ /app/runbooks/
COPY gate/ /app/gate/
COPY gateway/avd_gateway/ /app/gateway/avd_gateway/
COPY mcp_server/avd_swarm_mcp/ /app/mcp_server/avd_swarm_mcp/
COPY runner/avd_runner/ /app/runner/avd_runner/
COPY scripts/scan_issue_leaks.py /app/scripts/scan_issue_leaks.py
COPY scripts/public-ids.txt /app/scripts/public-ids.txt

RUN chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

LABEL org.opencontainers.image.source="https://github.com/avd-ops/avd-toolkit"

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps:/app:/app/runner:/app/gateway:/app/gate:/app/mcp_server:/app/scripts \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER nonroot

ENTRYPOINT ["/usr/bin/python3", "-m", "avd_runner", "alert-job"]
