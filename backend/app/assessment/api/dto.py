"""DTOs for Sentinel SIEM.

Data Transfer Objects for assessment API.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, field_validator


# Assessment DTOs

class AssessmentCreateDTO(BaseModel):
    """Assessment creation DTO."""

    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = None
    assessment_type: str = Field(default="custom")
    priority: str = Field(default="normal")
    organization_id: UUID
    profile_id: UUID | None = None
    scheduled_at: datetime | None = None
    metadata: dict[str, Any] | None = None
    tags: list[str] | None = None
    config: dict[str, Any] | None = None
    targets: list[TargetCreateDTO] | None = None

    @field_validator("assessment_type")
    @classmethod
    def validate_assessment_type(cls, v: str) -> str:
        valid_types = {"quick_scan", "full_assessment", "external_attack_surface",
                       "internal_network", "web_application", "compliance", "custom"}
        if v not in valid_types:
            raise ValueError(f"Invalid assessment type. Valid: {valid_types}")
        return v

    @field_validator("priority")
    @classmethod
    def validate_priority(cls, v: str) -> str:
        valid_priorities = {"low", "normal", "high", "critical"}
        if v not in valid_priorities:
            raise ValueError(f"Invalid priority. Valid: {valid_priorities}")
        return v


class AssessmentUpdateDTO(BaseModel):
    """Assessment update DTO."""

    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = None
    priority: str | None = None
    scheduled_at: datetime | None = None
    metadata: dict[str, Any] | None = None
    tags: list[str] | None = None
    config: dict[str, Any] | None = None


class AssessmentResponseDTO(BaseModel):
    """Assessment response DTO."""

    id: UUID
    name: str
    description: str | None = None
    assessment_type: str
    state: str
    priority: str
    organization_id: UUID
    profile_id: UUID | None = None
    created_by: UUID
    scheduled_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    cancelled_at: datetime | None = None
    failure_reason: str | None = None
    metadata: dict[str, Any] | None = None
    tags: list[str] | None = None
    config: dict[str, Any] | None = None
    error_count: int = 0
    retry_count: int = 0
    duration: float | None = None
    valid_transitions: list[str] = []

    class Config:
        from_attributes = True


class AssessmentListResponseDTO(BaseModel):
    """Assessment list response DTO."""

    items: list[AssessmentResponseDTO]
    total: int
    page: int
    page_size: int


# Target DTOs

class TargetCreateDTO(BaseModel):
    """Target creation DTO."""

    name: str = Field(..., min_length=1, max_length=255)
    target_type: str
    address: str = Field(..., min_length=1, max_length=500)
    port_range: str | None = None
    metadata: dict[str, Any] | None = None
    config: dict[str, Any] | None = None
    priority: int = Field(default=0, ge=0)
    group: str | None = None

    @field_validator("target_type")
    @classmethod
    def validate_target_type(cls, v: str) -> str:
        valid_types = {"single_host", "multiple_hosts", "cidr", "domain",
                       "subdomain", "url", "cloud_account", "kubernetes", "container"}
        if v not in valid_types:
            raise ValueError(f"Invalid target type. Valid: {valid_types}")
        return v


class TargetResponseDTO(BaseModel):
    """Target response DTO."""

    id: UUID
    assessment_id: UUID
    name: str
    target_type: str
    address: str
    port_range: str | None = None
    status: str
    metadata: dict[str, Any] | None = None
    config: dict[str, Any] | None = None
    validation_result: dict[str, Any] | None = None
    error_message: str | None = None
    priority: int = 0
    group: str | None = None

    class Config:
        from_attributes = True


# Profile DTOs

class ProfileCreateDTO(BaseModel):
    """Profile creation DTO."""

    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = None
    profile_type: str = Field(default="custom")
    organization_id: UUID | None = None
    scanners: list[dict[str, Any]] = Field(default_factory=list)
    config: dict[str, Any] | None = None
    tags: list[str] | None = None

    @field_validator("profile_type")
    @classmethod
    def validate_profile_type(cls, v: str) -> str:
        valid_types = {"quick_scan", "full_assessment", "external_attack_surface",
                       "internal_network", "web_application", "compliance", "custom"}
        if v not in valid_types:
            raise ValueError(f"Invalid profile type. Valid: {valid_types}")
        return v


class ProfileResponseDTO(BaseModel):
    """Profile response DTO."""

    id: UUID
    name: str
    description: str | None = None
    profile_type: str
    organization_id: UUID | None = None
    is_system: bool = False
    is_active: bool = True
    scanners: list[dict[str, Any]]
    config: dict[str, Any] | None = None
    tags: list[str] | None = None
    version: int = 1

    class Config:
        from_attributes = True


# Execution DTOs

class ExecutionResponseDTO(BaseModel):
    """Execution response DTO."""

    id: UUID
    assessment_id: UUID
    target_id: UUID
    scanner_type: str
    state: str
    phase: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration: int | None = None
    progress: int = 0
    result: dict[str, Any] | None = None
    error_message: str | None = None
    retry_count: int = 0
    max_retries: int = 3
    worker_id: str | None = None

    class Config:
        from_attributes = True


# Progress DTOs

class ProgressResponseDTO(BaseModel):
    """Progress response DTO."""

    id: UUID
    assessment_id: UUID
    overall_progress: int = 0
    total_targets: int = 0
    completed_targets: int = 0
    failed_targets: int = 0
    total_executions: int = 0
    completed_executions: int = 0
    failed_executions: int = 0
    scanner_progress: dict[str, int] = Field(default_factory=dict)
    target_progress: dict[str, int] = Field(default_factory=dict)
    started_at: datetime | None = None
    estimated_completion: datetime | None = None
    actual_completion: datetime | None = None
    duration_seconds: int | None = None

    class Config:
        from_attributes = True


# Summary DTOs

class SummaryResponseDTO(BaseModel):
    """Summary response DTO."""

    id: UUID
    assessment_id: UUID
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    informational_findings: int = 0
    risk_score: float = 0.0
    risk_level: str | None = None
    findings_by_type: dict[str, int] = Field(default_factory=dict)
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    recommendations: list[str] = Field(default_factory=list)

    class Config:
        from_attributes = True


# Schedule DTOs

class ScheduleCreateDTO(BaseModel):
    """Schedule creation DTO."""

    schedule_type: str = Field(default="immediate")
    interval_seconds: int | None = None
    cron_expression: str | None = None
    timezone: str = Field(default="UTC")
    max_runs: int | None = None
    config: dict[str, Any] | None = None

    @field_validator("schedule_type")
    @classmethod
    def validate_schedule_type(cls, v: str) -> str:
        valid_types = {"immediate", "scheduled", "recurring", "cron", "manual"}
        if v not in valid_types:
            raise ValueError(f"Invalid schedule type. Valid: {valid_types}")
        return v


class ScheduleResponseDTO(BaseModel):
    """Schedule response DTO."""

    id: UUID
    assessment_id: UUID
    schedule_type: str
    status: str
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    interval_seconds: int | None = None
    cron_expression: str | None = None
    timezone: str = "UTC"
    max_runs: int | None = None
    run_count: int = 0

    class Config:
        from_attributes = True


# Status DTOs

class AssessmentStatusDTO(BaseModel):
    """Assessment status DTO."""

    assessment: AssessmentResponseDTO
    targets: list[TargetResponseDTO]
    executions: list[ExecutionResponseDTO]
    valid_transitions: list[str]
