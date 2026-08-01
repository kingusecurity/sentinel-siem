# GitHub Actions Workflows

This directory contains the complete CI/CD pipeline for Sentinel SIEM.

## Workflow Architecture

```
                    ┌─────────────────────┐
                    │   ci.yml (orchestrator)   │
                    └──────────┬──────────┘
                               │
            ┌──────────────────┼──────────────────┐
            │                  │                  │
     ┌──────▼──────┐   ┌──────▼──────┐   ┌──────▼──────┐
     │  backend.yml │   │ frontend.yml│   │  docker.yml  │
     └──────┬──────┘   └──────┬──────┘   └──────┬──────┘
            │                  │                  │
     ┌──────▼──────┐   ┌──────▼──────┐   ┌──────▼──────┐
     │   lint       │   │   lint      │   │   backend   │
     │   typecheck  │   │   typecheck │   │   frontend  │
     │   test       │   │   build     │   │   hadolint  │
     │   coverage   │   │             │   │   trivy     │
     │   bandit     │   │             │   │             │
     └─────────────┘   └─────────────┘   └─────────────┘

     ┌─────────────────────────────────────────────────┐
     │              security.yml                       │
     │  python-audit | node-audit | secrets | semgrep  │
     └─────────────────────────────────────────────────┘

     ┌─────────────────────────────────────────────────┐
     │              codeql.yml                         │
     │  python | javascript-typescript | dockerfile    │
     └─────────────────────────────────────────────────┘
```

## Available Workflows

| Workflow | Trigger | Description |
|----------|---------|-------------|
| `ci.yml` | push, PR, merge_group | Main orchestrator — runs all quality gates |
| `backend.yml` | reusable | Python lint, type check, test, coverage, Bandit |
| `frontend.yml` | reusable | ESLint, TypeScript, Prettier, build |
| `docker.yml` | reusable | Multi-stage Docker builds, Hadolint, Trivy |
| `security.yml` | reusable, schedule | pip-audit, npm audit, Gitleaks, Semgrep, licenses |
| `codeql.yml` | push, PR, schedule | CodeQL SAST for Python, JS/TS, Dockerfiles |
| `release.yml` | tag push | **TEMPLATE (disabled)** — versioned releases |

## Quality Gates

All pipelines must pass before merge. The CI gate aggregates:

1. **Backend** — Ruff lint, Ruff format, MyPy strict, Pytest with coverage >= 80%, Bandit
2. **Frontend** — ESLint, TypeScript strict, Prettier, production build
3. **Docker** — Multi-stage build validation, non-root user check, healthcheck verification, Hadolint, Trivy
4. **Security** — Dependency auditing, secret scanning, SAST, license compliance

## Caching Strategy

| Component | Cache Key | Scope |
|-----------|-----------|-------|
| uv (Python) | `uv-{os}-{hash(requirements*)}` | Per Python version |
| pnpm (Node) | `pnpm-{os}-{hash(pnpm-lock)}` | Per Node version |
| Docker | GitHub Actions cache (`type=gha`) | Per build target |

## Concurrency

Each workflow uses concurrency groups to cancel in-progress runs when new commits are pushed:

```yaml
concurrency:
  group: {workflow}-{ref}
  cancel-in-progress: true
```

## Reusable Workflows

`backend.yml`, `frontend.yml`, `docker.yml`, and `security.yml` are all reusable workflows. They can be called from:

- `ci.yml` (orchestrated)
- Directly via `workflow_dispatch` (manual trigger)
- Other workflows via `workflow_call`

## Enabling Release Workflow

The `release.yml` workflow is currently disabled (template). To enable:

1. Remove the `if: false` line from the workflow
2. Create a [CHANGELOG.md](../../CHANGELOG.md) entry for the version
3. Push a tag: `git tag v1.0.0 && git push origin v1.0.0`
