# Roadmap

## Phase 1: Foundation (Current)

- [x] Repository structure
- [x] Backend scaffolding
- [x] Frontend scaffolding
- [x] Docker infrastructure
- [x] CI/CD pipelines
- [x] Documentation templates

## Phase 2: Core Infrastructure

- [ ] Database session management
- [ ] Redis client setup
- [ ] Celery worker configuration
- [ ] FastAPI app factory
- [ ] Middleware stack
- [ ] Exception handlers
- [ ] Structured logging
- [ ] Health check endpoints

## Phase 3: Domain Foundation

- [ ] Domain base classes (Entity, Value Object, Aggregate Root)
- [ ] Event bus implementation
- [ ] Mediator pattern implementation
- [ ] Unit of Work pattern
- [ ] Auth module skeleton
- [ ] Event module skeleton

## Phase 4: Feature Implementation

### P0 — Critical
- [ ] User authentication
- [ ] Event ingestion (Syslog, HTTP)
- [ ] Event normalization
- [ ] Streaming detection rules
- [ ] Alert management

### P1 — High
- [ ] Search engine
- [ ] Dashboarding
- [ ] Case management

### P2 — Medium
- [ ] Reporting
- [ ] Threat intelligence
- [ ] Asset inventory
- [ ] Administration module

### P3 — Low
- [ ] UEBA (User Entity Behavior Analytics)
- [ ] Plugin system

## Phase 5: Enterprise Readiness

- [ ] Multi-tenant support
- [ ] Performance optimization (100K+ EPS)
- [ ] Load testing
- [ ] Penetration testing
- [ ] Production deployment guide
- [ ] Disaster recovery procedures

## Version History

| Version | Target Date | Focus |
|---------|-------------|-------|
| 0.1.0 | 2026-07 | Project foundation |
| 0.2.0 | 2026-08 | Core infrastructure |
| 0.3.0 | 2026-09 | Domain foundation |
| 0.4.0 | 2026-10 | Auth + Event ingestion |
| 0.5.0 | 2026-11 | Detection + Alerts |
| 1.0.0 | 2027-01 | MVP release |
