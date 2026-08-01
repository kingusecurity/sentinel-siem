# Sentinel SIEM — Docker Configurations

## Overview

This directory contains Docker-related configuration files:

- `Dockerfile.backend` — Multi-stage backend build (dev + production)
- `Dockerfile.frontend` — Multi-stage frontend build (dev + production)
- `nginx.conf` — Nginx configuration for production frontend

## Backend Dockerfile

Multi-stage build with 5 stages:

1. **base** — Python 3.14-slim with system dependencies
2. **dependencies** — Production Python packages
3. **development** — Full dev environment with hot-reload
4. **production-build** — Build wheel package
5. **production** — Minimal production image

### Building

```bash
# Development image
docker build -f deployment/docker/Dockerfile.backend --target development .

# Production image
docker build -f deployment/docker/Dockerfile.backend --target production .
```

## Frontend Dockerfile

Multi-stage build with 5 stages:

1. **base** — Node 22-alpine with system utilities
2. **dependencies** — pnpm packages
3. **development** — Vite dev server with HMR
4. **production-build** — Build React application
5. **production** — Nginx serving static files

### Building

```bash
# Development image
docker build -f deployment/docker/Dockerfile.frontend --target development .

# Production image
docker build -f deployment/docker/Dockerfile.frontend --target production .
```

## Security

- All containers run as non-root user (`sentinel:1000`)
- Minimal base images (slim/alpine)
- No unnecessary packages installed
- Health checks configured for all services
- Security headers in nginx configuration
