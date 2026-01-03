"""Cybersecurity Plan Generator API endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Query
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from uuid import UUID
import uuid
from pydantic import BaseModel, Field
from datetime import datetime

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.user import UserRole
from app.models.project import Project
from app.models.plan import Plan, PlanStatus, Activity, ActivityStatus, WorkProduct, WorkProductStatus, Responsibility, RelevanceLevel
from app.services.plan.plan_generator import PlanGenerator
from app.services.plan.work_product_tracker import WorkProductTracker
from app.services.plan.responsibility_assigner import ResponsibilityAssigner

router = APIRouter(prefix="/plans", tags=["plans"])


# Pydantic models
class PlanCreate(BaseModel):
    """Plan creation model."""
    project_id: UUID
    title: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = None
    plan_type: str = "security_plan"
    target_standard: Optional[str] = None
    target_clause: Optional[str] = None
    start_date: Optional[str] = None  # ISO format datetime string


class PlanResponse(BaseModel):
    """Plan response model."""
    id: str
    project_id: str
    title: str
    description: Optional[str]
    plan_type: Optional[str]
    status: str
    target_standard: Optional[str]
    target_clause: Optional[str]
    scope: Optional[str]
    start_date: Optional[str]
    end_date: Optional[str]
    estimated_duration_days: Optional[int]
    progress_percentage: float
    activities_count: int
    completed_activities_count: int
    work_products_count: int
    completed_work_products_count: int
    created_at: str
    created_by: Optional[str]
    
    class Config:
        from_attributes = True
    
    @classmethod
    def from_orm(cls, obj):
        """Convert SQLAlchemy model to Pydantic model."""
        from datetime import datetime
        
        data_dict = {}
        for key in ['id', 'project_id', 'title', 'description', 'plan_type', 'status',
                   'target_standard', 'target_clause', 'scope', 'start_date', 'end_date',
                   'estimated_duration_days', 'progress_percentage', 'activities_count',
                   'completed_activities_count', 'work_products_count', 'completed_work_products_count',
                   'created_at', 'created_by']:
            if hasattr(obj, key):
                value = getattr(obj, key)
                if hasattr(value, 'value'):  # Enum
                    data_dict[key] = value.value
                elif isinstance(value, datetime):
                    data_dict[key] = value.isoformat()
                elif isinstance(value, uuid.UUID):
                    data_dict[key] = str(value)
                else:
                    data_dict[key] = value
        return cls(**data_dict)


class ActivityResponse(BaseModel):
    """Activity response model."""
    id: str
    plan_id: str
    title: str
    description: Optional[str]
    activity_type: Optional[str]
    relevance_level: str
    priority: Optional[str]
    is_mandatory: bool
    status: str
    planned_start_date: Optional[str]
    planned_end_date: Optional[str]
    actual_start_date: Optional[str]
    actual_end_date: Optional[str]
    estimated_hours: Optional[float]
    assigned_to: Optional[str]
    responsible_party: Optional[str]
    
    class Config:
        from_attributes = True


class WorkProductResponse(BaseModel):
    """Work product response model."""
    id: str
    plan_id: str
    activity_id: Optional[str]
    title: str
    description: Optional[str]
    work_product_type: Optional[str]
    status: str
    progress_percentage: float
    due_date: Optional[str]
    completed_date: Optional[str]
    assigned_to: Optional[str]
    quality_score: Optional[float]
    compliance_score: Optional[float]
    
    class Config:
        from_attributes = True
    
    @classmethod
    def from_orm(cls, obj):
        """Convert SQLAlchemy model to Pydantic model."""
        from datetime import datetime
        
        data_dict = {}
        for key in ['id', 'plan_id', 'activity_id', 'title', 'description', 'work_product_type',
                   'status', 'progress_percentage', 'due_date', 'completed_date', 'assigned_to',
                   'quality_score', 'compliance_score']:
            if hasattr(obj, key):
                value = getattr(obj, key)
                if value is None:
                    data_dict[key] = None
                elif hasattr(value, 'value'):  # Enum
                    data_dict[key] = value.value
                elif isinstance(value, datetime):
                    data_dict[key] = value.isoformat()
                elif isinstance(value, uuid.UUID):
                    data_dict[key] = str(value)
                else:
                    data_dict[key] = value
        return cls(**data_dict)


@router.post("", response_model=PlanResponse, status_code=status.HTTP_201_CREATED)
async def create_plan(
    plan_data: PlanCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Create and generate a new cybersecurity plan."""
    project = db.query(Project).filter(Project.id == plan_data.project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Check for duplicate plan (same title and project)
    existing_plan = db.query(Plan).filter(
        Plan.project_id == plan_data.project_id,
        Plan.title == plan_data.title
    ).first()
    if existing_plan:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"A plan with the title '{plan_data.title}' already exists for this project"
        )
    
    # Parse start date
    start_date = None
    if plan_data.start_date:
        try:
            start_date = datetime.fromisoformat(plan_data.start_date.replace('Z', '+00:00'))
        except ValueError:
            start_date = datetime.utcnow()
    else:
        start_date = datetime.utcnow()
    
    plan_generator = PlanGenerator(db)
    plan = plan_generator.generate_plan(
        project=project,
        title=plan_data.title,
        description=plan_data.description,
        plan_type=plan_data.plan_type,
        target_standard=plan_data.target_standard,
        target_clause=plan_data.target_clause,
        start_date=start_date,
        created_by=current_user.get("username")
    )
    
    return PlanResponse.from_orm(plan)


@router.post("/from-compliance", response_model=PlanResponse, status_code=status.HTTP_201_CREATED)
async def generate_compliance_plan(
    project_id: UUID,
    standard: str,
    clause_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Generate a compliance-focused plan."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Check for duplicate compliance plan
    # Compliance plans have a standard title format: "Compliance Plan - {standard}"
    expected_title = f"Compliance Plan - {standard}"
    existing_plan = db.query(Plan).filter(
        Plan.project_id == project_id,
        Plan.title == expected_title
    ).first()
    if existing_plan:
        clause_text = f" for clause {clause_id}" if clause_id else ""
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"A compliance plan for {standard}{clause_text} already exists for this project. Please use the existing plan or delete it first."
        )
    
    plan = plan_generator.generate_compliance_plan(project, standard, clause_id)
    
    return PlanResponse.from_orm(plan)


class RemediationPlanCreate(BaseModel):
    """Remediation plan creation model."""
    project_id: UUID
    vulnerability_ids: Optional[List[UUID]] = None


@router.post("/from-remediation", response_model=PlanResponse, status_code=status.HTTP_201_CREATED)
async def generate_remediation_plan(
    plan_data: RemediationPlanCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Generate a remediation-focused plan."""
    project = db.query(Project).filter(Project.id == plan_data.project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Check for duplicate remediation plan (same project and plan_type)
    # Remediation plans have a standard title format: "Remediation Plan - {project.name}"
    expected_title = f"Remediation Plan - {project.name}"
    existing_plan = db.query(Plan).filter(
        Plan.project_id == plan_data.project_id,
        Plan.title == expected_title
    ).first()
    if existing_plan:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"A remediation plan already exists for this project. Please use the existing plan or delete it first."
        )
    
    plan_generator = PlanGenerator(db)
    vuln_ids = [str(vid) for vid in plan_data.vulnerability_ids] if plan_data.vulnerability_ids else None
    plan = plan_generator.generate_remediation_plan(project, vuln_ids)
    
    return PlanResponse.from_orm(plan)


@router.get("", response_model=List[PlanResponse])
async def list_plans(
    project_id: Optional[UUID] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List all plans, optionally filtered by project or status."""
    query = db.query(Plan)
    
    if project_id:
        query = query.filter(Plan.project_id == project_id)
    
    if status:
        try:
            status_enum = PlanStatus(status)
            query = query.filter(Plan.status == status_enum)
        except ValueError:
            pass
    
    plans = query.all()
    return [PlanResponse.from_orm(p) for p in plans]


@router.get("/{plan_id}", response_model=dict)
async def get_plan(
    plan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a plan with full details including summary."""
    plan = db.query(Plan).filter(Plan.id == plan_id).first()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan not found"
        )
    
    plan_generator = PlanGenerator(db)
    summary = plan_generator.get_plan_summary(plan)
    
    return summary


@router.get("/{plan_id}/activities", response_model=List[ActivityResponse])
async def list_activities(
    plan_id: UUID,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List activities for a plan."""
    query = db.query(Activity).filter(Activity.plan_id == plan_id)
    
    if status:
        try:
            status_enum = ActivityStatus(status)
            query = query.filter(Activity.status == status_enum)
        except ValueError:
            pass
    
    activities = query.all()
    return [ActivityResponse.from_orm(a) for a in activities]


@router.get("/{plan_id}/work-products", response_model=List[WorkProductResponse])
async def list_work_products(
    plan_id: UUID,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List work products for a plan."""
    query = db.query(WorkProduct).filter(WorkProduct.plan_id == plan_id)
    
    if status:
        try:
            status_enum = WorkProductStatus(status)
            query = query.filter(WorkProduct.status == status_enum)
        except ValueError:
            pass
    
    work_products = query.all()
    return [WorkProductResponse.from_orm(wp) for wp in work_products]


@router.get("/{plan_id}/work-products/summary", response_model=dict)
async def get_work_product_summary(
    plan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get work product summary for a plan."""
    plan = db.query(Plan).filter(Plan.id == plan_id).first()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan not found"
        )
    
    tracker = WorkProductTracker(db)
    summary = tracker.get_work_product_summary(plan)
    
    return summary


@router.post("/{plan_id}/work-products/{work_product_id}/link-scan")
async def link_work_product_to_scan(
    plan_id: UUID,
    work_product_id: UUID,
    scan_id: UUID = Query(..., description="Scan ID"),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Link a work product to a scan."""
    from app.models.scan import Scan
    
    work_product = db.query(WorkProduct).filter(
        WorkProduct.id == work_product_id,
        WorkProduct.plan_id == plan_id
    ).first()
    if not work_product:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Work product not found"
        )
    
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found"
        )
    
    tracker = WorkProductTracker(db)
    tracker.link_work_product_to_scan(work_product, scan)
    
    return {"message": "Work product linked to scan successfully"}


@router.post("/{plan_id}/work-products/{work_product_id}/update-progress")
async def update_work_product_progress(
    plan_id: UUID,
    work_product_id: UUID,
    progress_percentage: float,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Update work product progress."""
    work_product = db.query(WorkProduct).filter(
        WorkProduct.id == work_product_id,
        WorkProduct.plan_id == plan_id
    ).first()
    if not work_product:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Work product not found"
        )
    
    wp_status = None
    if status:
        try:
            wp_status = WorkProductStatus(status)
        except ValueError:
            pass
    
    tracker = WorkProductTracker(db)
    tracker.update_work_product_progress(work_product, progress_percentage, wp_status)
    
    return {"message": "Work product progress updated successfully"}


@router.get("/{plan_id}/responsibilities", response_model=List[dict])
async def list_responsibilities(
    plan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List responsibilities for a plan."""
    responsibilities = db.query(Responsibility).filter(
        Responsibility.plan_id == plan_id
    ).all()
    
    return [
        {
            "id": str(r.id),
            "plan_id": str(r.plan_id),
            "activity_id": str(r.activity_id) if r.activity_id else None,
            "work_product_id": str(r.work_product_id) if r.work_product_id else None,
            "role": r.role,
            "responsible_party": r.responsible_party,
            "responsibility_type": r.responsibility_type,
            "status": r.status,
            "assigned_date": r.assigned_date.isoformat() if r.assigned_date else None,
            "due_date": r.due_date.isoformat() if r.due_date else None,
            "completed_date": r.completed_date.isoformat() if r.completed_date else None
        }
        for r in responsibilities
    ]


@router.get("/workload/{username}", response_model=dict)
async def get_user_workload(
    username: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get workload summary for a user."""
    assigner = ResponsibilityAssigner(db)
    summary = assigner.get_workload_summary(username)
    
    return summary


@router.patch("/{plan_id}/status")
async def update_plan_status(
    plan_id: UUID,
    new_status: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Update plan status."""
    plan = db.query(Plan).filter(Plan.id == plan_id).first()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan not found"
        )
    
    try:
        status_enum = PlanStatus(new_status)
        plan.status = status_enum
        db.commit()
        
        return {"plan_id": str(plan.id), "status": plan.status.value}
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status: {new_status}"
        )


@router.post("/{plan_id}/update-progress")
async def update_plan_progress(
    plan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Manually trigger plan progress update."""
    plan = db.query(Plan).filter(Plan.id == plan_id).first()
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan not found"
        )
    
    plan_generator = PlanGenerator(db)
    plan_generator.update_plan_progress(plan)
    
    return {"message": "Plan progress updated", "progress_percentage": plan.progress_percentage}

