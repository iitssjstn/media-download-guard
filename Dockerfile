FROM python:3.12-alpine
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    GUARD_DATA_DIR=/data GUARD_GATE_BIND=0.0.0.0 \
    GUARD_DASHBOARD_BIND=0.0.0.0 GUARD_DASHBOARD_PORT=6777
WORKDIR /app
RUN mkdir -p /data && chown 65532:65532 /data && chmod 700 /data
COPY --chown=65532:65532 guard.py gate.py gateway.py dashboard_server.py ./
COPY --chown=65532:65532 dashboard/ ./dashboard/
USER 65532:65532
RUN python -c "import dashboard_server, gateway"
EXPOSE 6768 6777
ENTRYPOINT ["python", "-c", "import dashboard_server, gateway; from threading import Thread; Thread(target=gateway.main, daemon=True).start(); dashboard_server.main()"]
