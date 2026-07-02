"""Aggregate all sub-routers into a single api_router."""
from fastapi import APIRouter

from app.api.routes import admin, health, webhook

api_router = APIRouter()
api_router.include_router(health.router, tags=["health"])
api_router.include_router(webhook.router, tags=["webhook"])
api_router.include_router(admin.router, tags=["admin"])
