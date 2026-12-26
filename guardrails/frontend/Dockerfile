# Caju Guardrails v6 — web UI (nginx unprivileged)
FROM node:22-bookworm-slim AS build

WORKDIR /w

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

# ---------------------------------------------------------------------------
FROM nginxinc/nginx-unprivileged:alpine

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY security-headers.inc /etc/nginx/conf.d/security-headers.inc
COPY --from=build /w/dist /usr/share/nginx/html

EXPOSE 8080

# image already runs as non-root (uid 101) and listens on 8080
