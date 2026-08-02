"""V1 API Router for Sentinel SIEM.

Main router for API v1 endpoints.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.routers.v1.health import router as health_router
from app.api.routers.v1.auth import router as auth_router
from app.api.routers.v1.assessments import router as assessments_router
from app.api.routers.v1.assets import router as assets_router
from app.api.routers.v1.findings import router as findings_router
from app.api.routers.v1.reports import router as reports_router
from app.api.routers.v1.plugins import router as plugins_router
from app.api.routers.v1.organizations import router as organizations_router
from app.api.routers.v1.users import router as users_router

api_v1_router = APIRouter()

# Include all v1 routers
api_v1_router.include_router(health_router, tags=["Health"])
api_v1_router.include_router(auth_router, tags=["Authentication"])
api_v1_router.include_router(assessments_router, tags=["Assessments"])
api_v1_router.include_router(assets_router, tags=["Assets"])
api_v1_router.include_router(findings_router, tags=["Findings"])
api_v1_router.include_router(reports_router, tags=["Reports"])
api_v1_router.include_router(plugins_router, tags=["Plugins"])
api_v1_router.include_router(organizations_router, tags=["Organizations"])
api_v1_router.include_router(users_router, tags=["Users"])
