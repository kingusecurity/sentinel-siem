# Bootstrap Package

DI container and application bootstrap framework for Sentinel SIEM.

## Overview

The bootstrap package provides infrastructure for dependency injection,
service registration, and application lifecycle management.

## Architecture

```
bootstrap/
├── constants.py       # Enums and default values
├── exceptions.py      # Bootstrap-specific errors
├── interfaces.py      # Abstract base classes
├── scopes.py          # Thread-safe scope management
├── providers.py       # Provider system
├── registry.py        # Service registration
├── container.py       # DI container
├── lifecycle.py       # Lifecycle events
├── validation.py      # Container validation
├── discovery.py       # Service discovery
├── plugins.py         # Plugin management
├── health.py          # Health check framework
├── diagnostics.py     # Container introspection
├── application.py     # Application base class
├── startup.py         # Startup sequence
├── shutdown.py        # Graceful shutdown
└── bootstrap.py       # Bootstrap orchestrator
```

## Components

### ServiceContainer

DI container with singleton, scoped, and transient lifetimes.

```python
from app.core.bootstrap import ServiceContainer

container = ServiceContainer()
container.register_singleton(IMyService, MyServiceImpl)
container.build()

service = container.resolve(IMyService)
```

### LifecycleManager

Manages application lifecycle events with priority ordering.

```python
from app.core.bootstrap import LifecycleManager

manager = LifecycleManager()

@manager.on("startup", priority=10)
async def init_database():
    await db.connect()

await manager.emit("startup")
```

### PluginManager

Plugin discovery, loading, and lifecycle management.

```python
from app.core.bootstrap import PluginManager

manager = PluginManager()
manager.add_scan_path("app.plugins")
plugins = manager.discover()
await manager.initialize_all(container)
```

### HealthCheckManager

Service health monitoring framework.

```python
from app.core.bootstrap import HealthCheckManager

manager = HealthCheckManager()

@manager.register("database")
async def check_database():
    await db.execute("SELECT 1")
    return {"status": "healthy"}

results = await manager.check_all()
```

### DiagnosticsManager

Container introspection and debugging.

```python
from app.core.bootstrap import DiagnosticsManager

diagnostics = DiagnosticsManager()
summary = diagnostics.get_summary()
```

### Bootstrap

Orchestrates the complete application lifecycle.

```python
from app.core.bootstrap import Bootstrap

bootstrap = Bootstrap()
bootstrap.configure(settings)
await bootstrap.startup()
# ... running ...
await bootstrap.shutdown()
```

## Usage

### Basic Bootstrap

```python
import asyncio
from app.core.bootstrap import Bootstrap

async def main():
    bootstrap = Bootstrap()
    
    settings = {
        "database_url": "postgresql://localhost/sentinel",
        "redis_url": "redis://localhost",
    }
    
    bootstrap.configure(settings)
    bootstrap.add_plugin_scan_path("app.plugins")
    
    await bootstrap.startup()
    
    # Application is running
    status = bootstrap.get_status()
    print(f"Status: {status['state']}")
    
    await bootstrap.shutdown()

asyncio.run(main())
```

### Custom Lifecycle Callbacks

```python
bootstrap = Bootstrap()

@bootstrap.lifecycle.on("startup", priority=5)
async def init_cache():
    await cache.connect()

@bootstrap.lifecycle.on("shutdown", priority=5)
async def close_cache():
    await cache.disconnect()
```

### Health Checks

```python
@bootstrap.health.register("database", priority=10)
async def check_database():
    result = await db.execute("SELECT 1")
    return {"status": "healthy", "latency_ms": result.duration}

@bootstrap.health.register("redis", priority=20)
async def check_redis():
    await redis.ping()
    return {"status": "healthy"}
```

## Design Decisions

1. **No implementations**: Infrastructure only; no business logic or health check implementations
2. **Thread-safe**: All operations support concurrent access
3. **Async-first**: Full async/await support throughout
4. **Error isolation**: One failed callback doesn't prevent others from running
5. **Timeout protection**: Shutdown operations have configurable timeouts

## Dependencies

- Python 3.14+
- asyncio (standard library)
- logging (standard library)
