# Contributing to Sentinel SIEM

Thank you for your interest in contributing to Sentinel SIEM! This document provides guidelines and instructions for contributing.

## Development Setup

1. Fork and clone the repository
2. Run `make setup` to install dependencies
3. Run `make dev-docker` to start infrastructure services
4. Run `make dev` to start development servers

## Branch Strategy

- `main` — Production-ready code
- `develop` — Integration branch
- `feature/*` — Feature branches (branch from `develop`)
- `release/*` — Release preparation
- `hotfix/*` — Emergency production fixes

## Commit Conventions

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): description

# Examples:
feat(event): implement syslog TCP receiver
fix(alert): correct deduplication window calculation
docs(arch): update data flow diagram
test(detection): add streaming rule evaluation tests
```

**Types:** `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `perf`, `security`

## Pull Request Process

1. Create a feature branch from `develop`
2. Implement changes with tests
3. Run `make lint` and `make test` locally
4. Push and create a Pull Request
5. Fill out the PR template completely
6. Address review feedback
7. Squash merge to `develop`

## Code Standards

### Python
- Follow PEP 8 (enforced by ruff)
- Type hints required on all public functions
- Maximum line length: 100 characters
- Use structured logging (structlog)

### TypeScript/React
- Strict TypeScript mode
- Use functional components with hooks
- Follow React naming conventions
- Use Tailwind CSS for styling

## Testing

- Write unit tests for all new domain logic
- Write integration tests for repository implementations
- Maintain minimum 80% code coverage
- Tests must pass before merge

## Documentation

- Update documentation for any API changes
- Add ADRs for architectural decisions
- Keep README.md current

## Questions?

Open a GitHub Discussion or reach out on Slack.
