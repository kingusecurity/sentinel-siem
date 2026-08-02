# Sentinel SIEM API Layer

Enterprise-grade FastAPI architecture following Clean Architecture principles.

## Overview

The API layer provides a production-ready REST API for the Sentinel SIEM platform. It follows strict separation of concerns and contains zero business logic.

## Architecture

```
api/
├── app.py                 # Application instance
├── factory.py             # Application factory
├── lifespan.py            # Startup/shutdown events
├── dependencies.py        # FastAPI dependencies
├── versioning.py          # API version management
├── constants.py           # API constants
├── exceptions.py          # Exception handling
├── openapi.py             # OpenAPI customization
├── docs.py                # Documentation customization
├── responses.py           # Response envelope
├── pagination.py          # Pagination support
├── filters.py             # Query filtering
├── sorting.py             # Query sorting
├── metadata.py            # Application metadata
├── health.py              # Health endpoints
├── middleware/             # Request processing
├── routers/               # API endpoints
├── schemas/               # Request/Response DTOs
└── dependencies/          # DI components
```

## Application Factory

The application factory creates and configures FastAPI instances:

```python
from app.api.factory import create_application

app = create_application(
    title="Sentinel SIEM",
    version="0.3.0",
    debug=False,
)
```

## Router Registration

Routers are organized by API version:

```python
# app/api/routers/v1/router.py
api_v1_router = APIRouter()
api_v1_router.include_router(health_router, tags=["Health"])
api_v1_router.include_router(assessments_router, tags=["Assessments"])
# ...
```

## API Versioning

API endpoints are versioned via URL path:

- `/api/v1/` - Current stable version
- `/api/v2/` - Future version

The `APIVersionManager` makes adding new versions simple:

```python
from app.api.versioning import APIVersionManager

manager = APIVersionManager()
manager.register_version("v1", v1_router)
manager.register_version("v2", v2_router)  # When ready
```

## Response Format

All endpoints return a standard envelope:

```json
{
    "success": true,
    "data": {},
    "errors": [],
    "meta": {
        "timestamp": "2024-01-01T00:00:00Z",
        "version": "0.3.0",
        "request_id": "uuid",
        "correlation_id": "uuid"
    }
}
```

## Error Handling

Errors follow RFC 7807 Problem Details:

```json
{
    "type": "https://api.sentinel-siem.com/errors/validation",
    "title": "Validation Error",
    "status": 422,
    "detail": "Request validation failed",
    "instance": "/api/v1/assessments",
    "extensions": {
        "errors": [...]
    }
}
```

## Request Validation

Pydantic v2 models separate concerns:

```python
# Request DTO
class AssessmentCreateRequest(BaseModel):
    name: str
    assessment_type: str
    organization_id: str

# Response DTO
class AssessmentResponse(BaseModel):
    id: str
    name: str
    status: str
    created_at: datetime
```

## Middleware Stack

Middleware executes in registration order:

1. `RequestIDMiddleware` - Unique request identification
2. `CorrelationMiddleware` - Distributed tracing
3. `LoggingMiddleware` - Request/response logging
4. `TimingMiddleware` - Performance measurement
5. `CompressionMiddleware` - Response compression
6. `SecurityHeadersMiddleware` - Security headers
7. `TrustedHostMiddleware` - Host validation
8. `ExceptionHandlerMiddleware` - Global error handling

## Dependencies

FastAPI dependency injection provides:

```python
@router.get("/assessments")
async def list_assessments(
    pagination: OffsetPaginationParams = Depends(),
    filters: AssessmentFilter = Depends(),
    sort: AssessmentSort = Depends(),
    user: dict = Depends(require_authentication),
) -> APIResponse:
    ...
```

## Pagination

### Offset Pagination

```
GET /api/v1/assessments?page=1&page_size=20
```

Response includes:
- `pagination.total_count`
- `pagination.page`
- `pagination.page_size`
- `pagination.has_next`
- `pagination.has_prev`

### Cursor Pagination

```
GET /api/v1/assessments?cursor=abc123&page_size=20
```

## Filtering

Query parameters for filtering:

```
GET /api/v1/assessments?status=active&severity=critical&search=sql
```

## Sorting

Query parameters for sorting:

```
GET /api/v1/assessments?sort_by=created_at&sort_order=desc
```

## Health Endpoints

```
GET /api/v1/health          # Full health check
GET /api/v1/health/live     # Liveness probe
GET /api/v1/health/ready    # Readiness probe
GET /api/v1/status          # Application status
GET /api/v1/version         # Version info
```

## OpenAPI

Customized OpenAPI schema with:
- Server configurations
- Security schemes (JWT, API Key)
- Tag descriptions
- Standard error responses

Access:
- Swagger UI: `/docs`
- ReDoc: `/redoc`
- OpenAPI JSON: `/openapi.json`

## Security Preparedness

Extension points ready for:
- JWT authentication
- OAuth2 flows
- API key validation
- RBAC authorization
- Rate limiting
- CORS configuration

## Running

```bash
# Development
uvicorn app.api.app:application --reload --host 0.0.0.0 --port 8000

# Production
uvicorn app.api.app:application --host 0.0.0.0 --port 8000 --workers 4
```

## Testing

```bash
# Run tests
pytest app/api/tests/

# With coverage
pytest app/api/tests/ --cov=app.api --cov-report=html
```

## Best Practices

1. **No Business Logic** - API layer only handles HTTP concerns
2. **DTO Separation** - Request/Response models never expose domain entities
3. **Dependency Injection** - All dependencies are injectable
4. **Async First** - All endpoints are async
5. **Type Safety** - Full type hints with Pydantic v2
6. **Error Handling** - Consistent RFC 7807 responses
7. **Documentation** - Auto-generated OpenAPI docs
