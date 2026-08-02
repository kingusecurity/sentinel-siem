# Assessment Engine

Enterprise-grade cybersecurity assessment orchestration engine for Sentinel SIEM.

## Overview

The Assessment Engine manages the complete lifecycle of cybersecurity assessments, from creation through execution to completion. It provides a robust, scalable, and extensible framework for orchestrating security scans and assessments.

### Key Features

- **State Machine**: Enforced lifecycle state transitions
- **Execution Planning**: Intelligent execution plan generation
- **Parallel Execution**: Support for concurrent scanner execution
- **Progress Tracking**: Real-time progress monitoring
- **Event System**: Comprehensive event publishing
- **Validation**: Input validation and target verification
- **Scheduling**: Flexible assessment scheduling
- **Retry Logic**: Automatic retry for failed executions

## Architecture

```
assessment/
├── models/           # Domain models (7 files)
├── services/         # Business logic (5 files)
├── engine/           # Core engine (6 files)
├── workflows/        # Pre-defined workflows (6 files)
├── validation/       # Validation utilities (3 files)
├── events/           # Event system (2 files)
└── api/              # API DTOs and mappers (2 files)
```

## Assessment Lifecycle

### States

| State | Description | Terminal |
|-------|-------------|----------|
| `draft` | Initial state, not yet queued | No |
| `queued` | Queued for execution | No |
| `planning` | Execution plan being created | No |
| `running` | Actively executing | No |
| `paused` | Paused by user | No |
| `completed` | Successfully completed | Yes |
| `cancelled` | Cancelled by user | Yes |
| `failed` | Failed due to error | No |
| `archived` | Archived for history | Yes |

### State Transitions

```
draft → queued, cancelled
queued → planning, cancelled
planning → running, queued, cancelled, failed
running → paused, completed, cancelled, failed
paused → running, cancelled
completed → archived
cancelled → (terminal)
failed → queued
archived → (terminal)
```

### Usage

```python
from app.assessment import AssessmentStateMachine, AssessmentState

sm = AssessmentStateMachine()

# Check if transition is valid
if sm.can_transition(AssessmentState.DRAFT, AssessmentState.QUEUED):
    sm.transition(assessment, AssessmentState.QUEUED)
```

## Target Types

| Type | Description | Example |
|------|-------------|---------|
| `single_host` | Single IP or hostname | `192.168.1.1` |
| `multiple_hosts` | Comma-separated list | `192.168.1.1,192.168.1.2` |
| `cidr` | CIDR notation | `192.168.1.0/24` |
| `domain` | Domain name | `example.com` |
| `subdomain` | Subdomain | `api.example.com` |
| `url` | Web URL | `https://example.com` |
| `cloud_account` | Cloud account ID | `aws-account-id` |
| `kubernetes` | K8s cluster | Future |
| `container` | Container | Future |

### Usage

```python
from app.assessment import TargetService, TargetType

target_service = TargetService(session)

target = await target_service.create_target(
    assessment_id=assessment_id,
    data={
        "name": "Web Server",
        "target_type": TargetType.SINGLE_HOST,
        "address": "192.168.1.100",
        "port_range": "80,443",
    }
)
```

## Assessment Profiles

Profiles define which scanners to use for an assessment.

### Pre-defined Profiles

| Profile | Scanners |
|---------|----------|
| Quick Scan | Port Scanner, Vulnerability Scanner |
| Full Assessment | Port, Vulnerability, Web, SSL, DNS |
| External Attack Surface | Subdomain, Port, Web, SSL |
| Internal Network | Port, Vulnerability |
| Web Application | Web, SSL |
| Compliance | Compliance Scanner |

### Custom Profiles

```python
from app.assessment import ProfileService, ScannerType

profile_service = ProfileService(session)

profile = await profile_service.create_profile(
    data={
        "name": "Custom Web Scan",
        "profile_type": "custom",
        "scanners": [
            {"type": ScannerType.WEB_SCANNER, "config": {"max_depth": 3}},
            {"type": ScannerType.SSL_SCANNER},
        ],
    },
    created_by=user_id,
)
```

## Execution Planning

The planner creates optimized execution plans.

### Features

- **Dependency Resolution**: Handles scanner dependencies
- **Parallel Execution**: Groups tasks for parallel execution
- **Priority Ordering**: Respects target priorities
- **Duration Estimation**: Estimates total execution time

### Usage

```python
from app.assessment import ExecutionPlanner

planner = ExecutionPlanner()
plan = await planner.create_plan(assessment, targets)

print(f"Total tasks: {plan.total_tasks}")
print(f"Scanner types: {plan.scanner_types}")
print(f"Estimated duration: {plan.estimated_duration}s")
```

## Progress Tracking

Real-time progress monitoring per assessment, scanner, and target.

### Metrics

- Overall progress (0-100%)
- Per-scanner progress
- Per-target progress
- Estimated completion time
- Duration tracking
- Success/failure counts

### Usage

```python
from app.assessment import AssessmentService

service = AssessmentService(session)
progress = await service.get_progress(assessment_id)

print(f"Progress: {progress.overall_progress}%")
print(f"ETA: {progress.estimated_completion}")
```

## Events

Comprehensive event system for monitoring and integration.

### Event Types

| Event | Description |
|-------|-------------|
| `assessment.created` | Assessment created |
| `assessment.queued` | Assessment queued |
| `assessment.started` | Assessment started |
| `assessment.paused` | Assessment paused |
| `assessment.resumed` | Assessment resumed |
| `assessment.completed` | Assessment completed |
| `assessment.cancelled` | Assessment cancelled |
| `assessment.failed` | Assessment failed |
| `execution.created` | Execution created |
| `execution.started` | Execution started |
| `execution.completed` | Execution completed |
| `execution.failed` | Execution failed |
| `target.added` | Target added |
| `target.validated` | Target validated |

### Usage

```python
from app.assessment import AssessmentEventPublisher

publisher = AssessmentEventPublisher()

# Subscribe to events
publisher.subscribe("assessment.completed", handle_completed)

# Events are published automatically during lifecycle
await publisher.publish_completed(assessment)
```

## Scheduling

Flexible scheduling options for assessments.

### Schedule Types

| Type | Description |
|------|-------------|
| `immediate` | Execute immediately |
| `scheduled` | Execute at specific time |
| `recurring` | Execute at intervals |
| `cron` | Execute on cron schedule |
| `manual` | Manual trigger only |

### Usage

```python
from app.assessment import SchedulerService, ScheduleType

scheduler = SchedulerService(session)

# Immediate execution
schedule = await scheduler.create_schedule(
    assessment_id=assessment_id,
    data={"schedule_type": ScheduleType.IMMEDIATE},
    created_by=user_id,
)

# Recurring execution
schedule = await scheduler.create_schedule(
    assessment_id=assessment_id,
    data={
        "schedule_type": ScheduleType.RECURRING,
        "interval_seconds": 3600,  # Every hour
    },
    created_by=user_id,
)
```

## Workflows

Pre-defined workflows for common operations.

### Available Workflows

- `CreateAssessmentWorkflow`: Create new assessment
- `StartAssessmentWorkflow`: Start assessment
- `PauseAssessmentWorkflow`: Pause running assessment
- `ResumeAssessmentWorkflow`: Resume paused assessment
- `CancelAssessmentWorkflow`: Cancel assessment
- `CompleteAssessmentWorkflow`: Complete assessment

### Usage

```python
from app.assessment import CreateAssessmentWorkflow, AssessmentOrchestrator

orchestrator = AssessmentOrchestrator(
    assessment_service=assessment_service,
    target_service=target_service,
    execution_service=execution_service,
)

workflow = CreateAssessmentWorkflow(orchestrator)
assessment = await workflow.execute(data, created_by=user_id)
```

## Validation

Input validation for targets and profiles.

### Target Validation

```python
from app.assessment import TargetValidator

validator = TargetValidator()
result = await validator.validate({
    "name": "Web Server",
    "target_type": "single_host",
    "address": "192.168.1.100",
})

if result.is_valid:
    # Proceed with creation
    pass
else:
    print(result.errors)
```

### Profile Validation

```python
from app.assessment import ProfileValidator

validator = ProfileValidator()
result = await validator.validate({
    "name": "Custom Profile",
    "scanners": [{"type": "port_scanner"}],
})

if result.is_valid:
    # Proceed with creation
    pass
```

## Extension Points

### Custom Scanners

Implement scanner types by:

1. Adding to `ScannerType` enum
2. Implementing scanner adapter (not in this module)
3. Registering with dispatcher

### Custom Policies

Extend assessment policies by:

1. Creating policy class
2. Registering with policy engine
3. Implementing evaluation logic

### Custom Events

Add custom events by:

1. Defining event class
2. Registering with publisher
3. Implementing handler

## Quality Requirements

- Python 3.14+
- Full type hints
- SOLID principles
- DDD patterns
- Clean Architecture
- Async-ready
- Dependency injection
- Highly testable

## API Reference

### DTOs

- `AssessmentCreateDTO`: Create assessment
- `AssessmentUpdateDTO`: Update assessment
- `AssessmentResponseDTO`: Assessment response
- `TargetCreateDTO`: Create target
- `ProfileCreateDTO`: Create profile
- `ExecutionResponseDTO`: Execution response
- `ProgressResponseDTO`: Progress response
- `SummaryResponseDTO`: Summary response
- `ScheduleCreateDTO`: Create schedule

### Mapper

```python
from app.assessment import AssessmentMapper

dto = AssessmentMapper.to_assessment_response(assessment)
```

## File Count

- **Models**: 7 files
- **Services**: 5 files
- **Engine**: 6 files
- **Workflows**: 6 files
- **Validation**: 3 files
- **Events**: 2 files
- **API**: 2 files
- **Init**: 7 files
- **README**: 1 file

**Total**: 39 files
