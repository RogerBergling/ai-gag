# syntax=docker/dockerfile:1.7

# Hardened OpenCode server for the ai-gag gateway.
# The managed config denies every tool; OpenCode only receives sanitized files
# in the shared /workspace volume and never sees the original uploads.
FROM ghcr.io/anomalyco/opencode:2.7.0@sha256:eec89022e4457f0d8039f279ac30a12724c705a78f5d24ed57cbca2db0d7739c

LABEL org.opencontainers.image.title="ai-gag OpenCode gateway" \
      org.opencontainers.image.description="Scoped OpenCode server for approved sanitized ai-gag evidence" \
      org.opencontainers.image.source="https://github.com/RogerBergling/ai-gag" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Roger Bergling"

USER root
RUN apk upgrade --no-cache \
    && apk add --no-cache curl \
    && mkdir -p /data/.local/share /data/.config /data/.local/state /data/.cache /workspace/artifacts /etc/opencode \
    && chown -R 1000:1000 /data /workspace \
    && touch /data/.keep /data/.local/share/.keep /workspace/.keep /workspace/artifacts/.keep \
    && chown 1000:1000 /data/.keep /data/.local/share/.keep /workspace/.keep /workspace/artifacts/.keep
COPY opencode.json /etc/opencode/opencode.json
RUN chmod 0644 /etc/opencode/opencode.json

ENV HOME=/data \
    XDG_DATA_HOME=/data/.local/share \
    XDG_CONFIG_HOME=/data/.config \
    XDG_STATE_HOME=/data/.local/state \
    XDG_CACHE_HOME=/data/.cache \
    OPENCODE_DISABLE_FREE_MODELS=1

USER 1000:1000
WORKDIR /workspace

EXPOSE 4096

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=5 \
  CMD curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4096/api/info | grep -Eq '^(200|401)$'

ENTRYPOINT ["opencode"]
CMD ["serve", "--hostname", "0.0.0.0", "--port", "4096"]
