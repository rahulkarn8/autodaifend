"""Project management endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from typing import List, Optional
from pydantic import BaseModel, field_serializer, field_validator, model_validator
from datetime import datetime
from uuid import UUID
import os
import subprocess
import tempfile
import shutil
from pathlib import Path

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.core.config import settings
from app.models.project import Project, ProjectType, PlatformType
from app.models.user import UserRole
from app.services.git_service import GitService

router = APIRouter()


class ProjectCreate(BaseModel):
    """Project creation model."""
    name: str
    description: Optional[str] = None
    project_type: ProjectType
    platform_type: PlatformType
    version: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    source_path: Optional[str] = None  # Path to source code directory
    
    # Git integration
    git_url: Optional[str] = None  # Git repository URL to clone
    git_branch: Optional[str] = "main"  # Git branch to checkout (default: main)
    git_username: Optional[str] = None  # Git username for authentication (if needed)
    git_token: Optional[str] = None  # Git token/password for authentication (if needed)
    initialize_git: bool = False  # If True and no git_url, initialize git in source_path


class ProjectUpdate(BaseModel):
    """Project update model."""
    name: Optional[str] = None
    description: Optional[str] = None
    version: Optional[str] = None
    status: Optional[str] = None


class ProjectResponse(BaseModel):
    """Project response model."""
    id: UUID
    name: str
    description: Optional[str]
    project_type: str
    platform_type: str
    version: Optional[str]
    manufacturer: Optional[str]
    model: Optional[str]
    source_path: Optional[str]
    status: str
    git_url: Optional[str]
    git_branch: Optional[str]
    git_commit: Optional[str]
    git_initialized: Optional[str]
    created_at: str
    updated_at: str

    class Config:
        from_attributes = True
    
    @model_validator(mode='before')
    @classmethod
    def convert_enums_and_datetimes(cls, data):
        """Convert enums and datetimes to strings before validation."""
        # Handle SQLAlchemy model object
        if hasattr(data, '__dict__') and not isinstance(data, dict):
            data_dict = {}
            for key in ['id', 'name', 'description', 'project_type', 'platform_type', 
                       'version', 'manufacturer', 'model', 'source_path', 'status',
                       'git_url', 'git_branch', 'git_commit', 'git_initialized',
                       'created_at', 'updated_at']:
                if hasattr(data, key):
                    value = getattr(data, key)
                    # Convert enum to string
                    if hasattr(value, 'value'):
                        data_dict[key] = value.value
                    # Convert datetime to string
                    elif isinstance(value, datetime):
                        data_dict[key] = value.isoformat()
                    else:
                        data_dict[key] = value
            return data_dict
        # Handle dict input
        elif isinstance(data, dict):
            if 'project_type' in data and hasattr(data['project_type'], 'value'):
                data['project_type'] = data['project_type'].value
            if 'platform_type' in data and hasattr(data['platform_type'], 'value'):
                data['platform_type'] = data['platform_type'].value
            if 'created_at' in data and isinstance(data['created_at'], datetime):
                data['created_at'] = data['created_at'].isoformat()
            if 'updated_at' in data and isinstance(data['updated_at'], datetime):
                data['updated_at'] = data['updated_at'].isoformat()
        return data


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
async def create_project(
    project_data: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.PROJECT_MANAGER.value]))
):
    """Create a new project."""
    try:
        # Check if project with same name already exists
        existing_project = db.query(Project).filter(Project.name == project_data.name).first()
        if existing_project:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Project with name '{project_data.name}' already exists. Please choose a different name."
            )
        
        # Ensure enum values are properly converted
        # Pydantic should handle this, but we'll be explicit
        project_type = project_data.project_type
        platform_type = project_data.platform_type
        
        # If they're strings, convert to enum
        if isinstance(project_type, str):
            try:
                project_type = ProjectType(project_type)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid project_type: {project_type}. Must be one of: {[e.value for e in ProjectType]}"
                )
        
        if isinstance(platform_type, str):
            try:
                platform_type = PlatformType(platform_type)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid platform_type: {platform_type}. Must be one of: {[e.value for e in PlatformType]}"
                )
        
        # Determine source path
        source_path = project_data.source_path
        git_url = project_data.git_url
        git_branch = project_data.git_branch or "main"
        git_initialized = "false"
        git_commit = None
        final_source_path = source_path

        # Git integration logic
        if git_url:
            # Validate git URL
            if not GitService.validate_git_url(git_url):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid git URL format: {git_url}"
                )

            # Determine target path for cloning
            if not source_path:
                # Generate source path from project name
                base_dir = getattr(settings, "PROJECTS_DIR", "./projects")
                os.makedirs(base_dir, exist_ok=True)
                # Sanitize project name for filesystem
                safe_name = "".join(c for c in project_data.name if c.isalnum() or c in ('-', '_')).strip()
                final_source_path = os.path.join(base_dir, safe_name)
            else:
                final_source_path = source_path

            # Clone repository
            success, message, git_metadata = GitService.clone_repository(
                git_url=git_url,
                target_path=final_source_path,
                branch=git_branch,
                username=project_data.git_username,
                token=project_data.git_token,
            )

            if not success:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Failed to clone git repository: {message}"
                )

            git_initialized = "true"
            git_commit = git_metadata.get("commit")
            git_branch = git_metadata.get("branch", git_branch)
            # Store original URL (without credentials)
            git_url = git_metadata.get("clone_url", git_url)

        elif project_data.initialize_git and source_path:
            # Initialize git in existing directory
            if not os.path.exists(source_path):
                os.makedirs(source_path, exist_ok=True)

            success, message = GitService.init_repository(source_path, initial_commit=True)
            if success:
                git_initialized = "true"
                git_commit = GitService.get_current_commit(source_path)
            # If init fails, we continue without git (non-blocking)
            final_source_path = source_path

        elif source_path:
            # Check if source_path is already a git repo
            if GitService.is_git_repo(source_path):
                git_initialized = "true"
                git_commit = GitService.get_current_commit(source_path)
                git_branch = GitService.get_current_branch(source_path) or "main"
                git_url = GitService.get_remote_url(source_path) or ""
            final_source_path = source_path

        # Create project with enum values converted to strings
        project = Project(
            name=project_data.name,
            description=project_data.description,
            project_type=project_type.value if hasattr(project_type, 'value') else str(project_type),
            platform_type=platform_type.value if hasattr(platform_type, 'value') else str(platform_type),
            version=project_data.version,
            manufacturer=project_data.manufacturer,
            model=project_data.model,
            source_path=final_source_path,
            git_url=git_url,
            git_branch=git_branch,
            git_commit=git_commit,
            git_initialized=git_initialized,
        )
        db.add(project)
        db.commit()
        db.refresh(project)
        return project
    except HTTPException:
        # Re-raise HTTP exceptions
        raise
    except ValueError as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid enum value: {str(e)}"
        )
    except IntegrityError as e:
        db.rollback()
        # Handle unique constraint violation (duplicate name)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Project with name '{project_data.name}' already exists. Please choose a different name."
        )
    except Exception as e:
        db.rollback()
        # For other errors, log and return generic message
        import traceback
        error_trace = traceback.format_exc()
        error_detail = f"Failed to create project: {str(e)}"
        # Log full traceback for debugging
        print(f"ERROR creating project: {error_trace}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=error_detail
        )


@router.get("", response_model=List[ProjectResponse])
async def list_projects(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List all projects."""
    projects = db.query(Project).offset(skip).limit(limit).all()
    return projects


@router.get("/{project_id}", response_model=ProjectResponse)
async def get_project(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a project by ID."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    return project


@router.put("/{project_id}", response_model=ProjectResponse)
async def update_project(
    project_id: UUID,
    project_data: ProjectUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.PROJECT_MANAGER.value]))
):
    """Update a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    update_data = project_data.dict(exclude_unset=True)
    for field, value in update_data.items():
        setattr(project, field, value)
    
    db.commit()
    db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value]))
):
    """Delete a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    db.delete(project)
    db.commit()
    return None

