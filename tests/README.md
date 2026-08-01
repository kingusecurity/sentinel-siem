# Tests

Root-level test directory for integration and end-to-end tests that span both backend and frontend.

## Structure

- `unit/` — Unit tests (not in this directory; see backend/tests/)
- `integration/` — Integration tests spanning backend services
- `e2e/` — End-to-end tests for full system workflows

## Running Tests

```bash
# All tests
make test

# Integration tests only
make test-integration

# End-to-end tests only
make test-e2e
```
