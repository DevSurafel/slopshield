# The GitHub App and dashboard. Deployment notes: docs/DEPLOY.md
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends docker-cli git \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY slopshield ./slopshield
RUN pip install --no-cache-dir ".[server,postgres]" \
 && useradd --uid 10001 --create-home slopshield \
 && install -d -o slopshield -g slopshield -m 700 /data

USER slopshield
ENV SLOPSHIELD_HOME=/data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["slopshield", "serve", "--host", "0.0.0.0", "--port", "8080"]
