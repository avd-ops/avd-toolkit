# avd-swarm S1a/Mode B agent API container image (ADR 0075 Phase B).
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
#
# Hardened 2-stage distroless build matching buddy/Dockerfile and mcp_server/Dockerfile:
# - Stage 1 installs pinned spikes/s1a/agent_api/requirements.txt into /opt/pydeps and stages runtime modules.
# - Stage 2 runs on shell-less distroless python3-debian13:nonroot (UID 65532) with root-owned read-only /app.

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS builder

WORKDIR /app

COPY spikes/s1a/agent_api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --target /opt/pydeps -r /tmp/requirements.txt

COPY governance/ /app/governance/
COPY contracts/ /app/contracts/
COPY catalog/ /app/catalog/
COPY runbooks/ /app/runbooks/
COPY gate/ /app/gate/
COPY gateway/avd_gateway/ /app/gateway/avd_gateway/
COPY runner/avd_runner/ /app/runner/avd_runner/
COPY scripts/claim_check.py /app/scripts/claim_check.py
COPY scripts/scan_issue_leaks.py /app/scripts/scan_issue_leaks.py
COPY scripts/public-ids.txt /app/scripts/public-ids.txt
COPY scripts/sot_tools/ /app/scripts/sot_tools/
COPY mcp_server/avd_swarm_mcp/__init__.py /app/mcp_server/avd_swarm_mcp/__init__.py
COPY mcp_server/avd_swarm_mcp/azure_readonly.py /app/mcp_server/avd_swarm_mcp/azure_readonly.py
COPY mcp_server/avd_swarm_mcp/benchmark.py /app/mcp_server/avd_swarm_mcp/benchmark.py
COPY mcp_server/avd_swarm_mcp/confinement.py /app/mcp_server/avd_swarm_mcp/confinement.py
COPY mcp_server/avd_swarm_mcp/contracts.py /app/mcp_server/avd_swarm_mcp/contracts.py
COPY mcp_server/avd_swarm_mcp/egress.py /app/mcp_server/avd_swarm_mcp/egress.py
COPY mcp_server/avd_swarm_mcp/kill_switch.py /app/mcp_server/avd_swarm_mcp/kill_switch.py
COPY mcp_server/avd_swarm_mcp/kql_validator.py /app/mcp_server/avd_swarm_mcp/kql_validator.py
COPY mcp_server/avd_swarm_mcp/mcp_apps.py /app/mcp_server/avd_swarm_mcp/mcp_apps.py
COPY mcp_server/avd_swarm_mcp/mission_overview.py /app/mcp_server/avd_swarm_mcp/mission_overview.py
COPY mcp_server/avd_swarm_mcp/threat_triage.py /app/mcp_server/avd_swarm_mcp/threat_triage.py
COPY mcp_server/avd_swarm_mcp/tools.py /app/mcp_server/avd_swarm_mcp/tools.py
COPY mcp_server/avd_swarm_mcp/workload_placement.py /app/mcp_server/avd_swarm_mcp/workload_placement.py
COPY mcp_server/avd_swarm_mcp/vendor/ /app/mcp_server/avd_swarm_mcp/vendor/
COPY spikes/s1a/agent_api/ /app/spikes/s1a/agent_api/

RUN chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

LABEL org.opencontainers.image.source="https://github.com/avd-ops/avd-toolkit"

WORKDIR /app

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps:/app:/app/gateway:/app/runner:/app/mcp_server:/app/spikes/s1a/agent_api \
    MODEL_PRICES_FILE=/app/governance/model-prices.yml \
    GATEWAY_CONFIG_FILE=/app/governance/gateway.yml \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    AVD_WORKBENCH_FANOUT=0

USER nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

ENTRYPOINT ["/usr/bin/python3", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080"]
