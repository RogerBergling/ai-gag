# syntax=docker/dockerfile:1.7

# ---- Build -----------------------------------------------------------------
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS build

WORKDIR /app
ENV CI=true

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

# ---- Runtime ---------------------------------------------------------------
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runtime

LABEL org.opencontainers.image.title="ai-gag" \
      org.opencontainers.image.description="Local-first redaction gate for prompts sent to AI models" \
      org.opencontainers.image.source="https://github.com/RogerBergling/ai-gag" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="Roger Bergling"

ENV NODE_ENV=production \
    TZ=UTC

# Patch base OS packages, remove build-time package managers (the app runs only
# the bundled server on the Node runtime), then prepare writable non-root dirs.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    && mkdir -p /app /data/db /workspace/artifacts \
    && chown -R 1000:1000 /app /data /workspace \
    && touch /data/.keep /data/db/.keep /workspace/.keep /workspace/artifacts/.keep \
    && chown 1000:1000 /data/.keep /data/db/.keep /workspace/.keep /workspace/artifacts/.keep

COPY --from=build --chown=1000:1000 /app/dist /app/dist
COPY --from=build --chown=1000:1000 /app/server/dist /app/server/dist

USER 1000:1000
WORKDIR /app

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8080/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server/dist/app.mjs"]
