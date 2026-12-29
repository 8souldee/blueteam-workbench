# Stage 1: Build self-contained single-file PWA (dist/index.html)
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src
RUN npm run build

# Stage 2: Minimal Python stdlib runtime (non-root, well under 100 MB)
FROM python:3.12-alpine AS runtime
WORKDIR /app
RUN addgroup -S appgroup && adduser -S appuser -G appgroup && mkdir -p /data && chown appuser:appgroup /data
COPY --from=builder /app/dist ./dist
COPY backend ./backend
USER appuser

ENV BIND_HOST=0.0.0.0
ENV WORKBENCH_DB_PATH=/data/blueteam_cases.sqlite3
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["python3", "backend/server.py", "8080"]
