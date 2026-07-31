# Sentinel SIEM — Docker Compose Configurations

## Overview

This directory contains Docker Compose configurations for different deployment scenarios:

- `docker-compose.yml` — Production-grade deployment
- `docker-compose.dev.yml` — Development overlay (extends base)

## Usage

### Production Deployment

```bash
# From the project root
docker compose -f deployment/compose/docker-compose.yml up -d
```

### Development (with hot-reload)

```bash
# From the project root
docker compose -f docker-compose.yml --profile dev up -d
# Or simply:
make up
```

## Services

| Service | Port | Description |
|---------|------|-------------|
| backend | 8000 | FastAPI application server |
| frontend | 3000 | React/Vite dev server |
| postgres | 5432 | PostgreSQL database |
| redis | 6379 | Redis cache/broker |
| pgadmin | 5050 | Database admin UI (dev only) |

## Environment Variables

Copy `.env.example` to `.env` and configure for your environment.
See `.env.example` for all available variables with documentation.
