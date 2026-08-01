# Architecture Overview

## Design Principles

Sentinel SIEM follows these architectural principles:

- **Clean Architecture** — Domain logic is isolated from infrastructure concerns
- **Modular Monolith** — Single deployable unit with clear module boundaries
- **Dependency Rule** — Source code dependencies point inward only
- **Domain-Driven Design** — Bounded contexts map to functional modules
- **Event-Driven** — Modules communicate via domain events

## Layer Diagram

```
┌─────────────────────────────────────────┐
│  Inbound Adapters (FastAPI, Syslog)     │
├─────────────────────────────────────────┤
│  Application Layer (Use Cases, DTOs)    │
├─────────────────────────────────────────┤
│  Domain Layer (Entities, Ports)         │
├─────────────────────────────────────────┤
│  Infrastructure Layer (Adapters)        │
└─────────────────────────────────────────┘
```

## Module Boundaries

Each bounded context (auth, event, detection, alert, search, dashboard, case, report, threat_intel, asset, user_entity, plugin, rbac, admin) follows the same internal structure:

```
module/
├── domain/
│   ├── entities/
│   ├── value_objects/
│   ├── events/
│   ├── services/
│   └── ports/
├── application/
│   ├── commands/
│   ├── queries/
│   ├── event_handlers/
│   └── dtos/
└── infrastructure/
    ├── repositories/
    └── adapters/
```

## Technology Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.14+, FastAPI, SQLAlchemy 2.x |
| Database | PostgreSQL 16, Redis 7 |
| Queue | Celery with Redis broker |
| Frontend | React 19, TypeScript 5.7, Vite 6 |
| UI | Tailwind CSS, shadcn/ui |
| Deployment | Docker, Docker Compose |
| CI/CD | GitHub Actions |

## Detailed Documentation

- [Architecture Design Document](docs/architecture/architecture-design-document.md)
- [Data Flow](docs/architecture/data-flow.md)
- [Architecture Decision Records](docs/adr/)
