FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .
COPY deploy ./deploy
RUN useradd --create-home --uid 10001 gw && mkdir /data && chown gw /data
USER gw
EXPOSE 8080 8081
HEALTHCHECK --interval=15s --timeout=3s CMD python -c "import urllib.request,sys;urllib.request.urlopen('http://127.0.0.1:8081/readyz')"
CMD ["mcpgw", "--config", "deploy/gateway.yaml", "--policy", "deploy/policy.yaml", "--data-dir", "/data", "--trust-first-sync", "--host", "0.0.0.0", "--http", "8080", "--admin-port", "8081"]
