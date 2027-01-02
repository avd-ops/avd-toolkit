# AVD Workbench / avd-buddy Container App image (docs/decisions/0010-avd-buddy-container-app-hosting.md, docs/workbench-spec.md).
# Community research project. Use at your own risk. No warranty. Provided as is; not affiliated with the author's employer or Microsoft.
#
# Hardened 2-stage build (LASR execution minimalism, ADR 0038):
# - Stage 1 installs pyyaml and generates PWA icons.
# - Stage 2 runs on shell-less distroless python3-debian13:nonroot (UID 65532) with root-owned read-only /app.

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS builder

WORKDIR /app/workbench

RUN pip install --no-cache-dir --target /opt/pydeps pyyaml==6.0.2

COPY workbench/assets/buddy/ /app/workbench/assets/buddy/
COPY workbench/assets/assistant/ /app/workbench/assets/assistant/
COPY workbench/governance/buddy-voice.yml /app/workbench/governance/buddy-voice.yml
COPY workbench/governance/assistant-triage.yml /app/workbench/governance/assistant-triage.yml
COPY workbench/governance/model-prices.yml /app/workbench/governance/model-prices.yml
COPY workbench/governance/assistant-index.yml /app/workbench/governance/assistant-index.yml
COPY workbench/governance/answers.yml /app/workbench/governance/answers.yml
COPY workbench/governance/policy.yml /app/workbench/governance/policy.yml
COPY workbench/governance/compliance.yml /app/workbench/governance/compliance.yml
COPY workbench/catalog/ /app/workbench/catalog/
COPY workbench/contracts/ /app/workbench/contracts/
COPY workbench/gate/ /app/workbench/gate/
COPY workbench/mcp_server/ /app/workbench/mcp_server/
COPY workbench/workbench_core/ /app/workbench/workbench_core/
COPY workbench/gateway/avd_gateway/__init__.py /app/workbench/gateway/avd_gateway/__init__.py
COPY workbench/gateway/avd_gateway/prices.py /app/workbench/gateway/avd_gateway/prices.py
COPY workbench/gateway/avd_gateway/operator_assertion.py /app/workbench/gateway/avd_gateway/operator_assertion.py
COPY workbench/scripts/voice_check.py /app/workbench/scripts/voice_check.py
COPY workbench/scripts/build_buddy_icons.py /app/workbench/scripts/build_buddy_icons.py
COPY workbench/scripts/scan_issue_leaks.py /app/workbench/scripts/scan_issue_leaks.py
COPY workbench/scripts/public-ids.txt /app/workbench/scripts/public-ids.txt
COPY workbench/buddy/ /app/workbench/buddy/
COPY portals/workbench/ /app/portals/workbench/
COPY portals/assets/ /app/portals/assets/

RUN python3 /app/workbench/scripts/build_buddy_icons.py && \
    chmod -R a-w /app /opt/pydeps

FROM gcr.io/distroless/python3-debian13:nonroot@sha256:ea9e345788506e3b546f48ac256f461ab4c98bd08360878ae27fb1ec500304f0

WORKDIR /app/workbench

COPY --from=builder --chown=0:0 /opt/pydeps /opt/pydeps
COPY --from=builder --chown=0:0 /app /app

ENV PYTHONPATH=/opt/pydeps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    BUDDY_REQUIRE_EASY_AUTH=true \
    BUDDY_SIM_MODE=false

USER nonroot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

CMD ["/app/workbench/buddy/server.py"]
