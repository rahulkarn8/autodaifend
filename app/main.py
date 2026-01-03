"""Main FastAPI application."""
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.database import get_db, engine, Base
from app.core.security import get_current_user, require_role
from app import api

# Import all models to ensure they are registered with SQLAlchemy
from app.models import *  # noqa: F401, F403

# Create database tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Production-grade Automotive Cybersecurity Platform",
    docs_url="/docs",
    redoc_url="/redoc",
    terms_of_service="https://daifend.ai/terms",
    contact={
        "name": "Daifend AI Corp",
        "url": "https://daifend.ai",
        "email": "contact@daifend.ai",
    },
    license_info={
        "name": "Proprietary",
        "url": "https://daifend.ai/license",
    },
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(api.router, prefix=settings.API_V1_PREFIX)


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "name": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "status": "operational",
        "docs": "/docs"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

