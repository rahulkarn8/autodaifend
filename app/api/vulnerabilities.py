"""Vulnerability management endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from pydantic import BaseModel, model_validator
from uuid import UUID
from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity, VulnerabilityStatus
from app.models.user import UserRole
from app.services.explainable_ai.engine import ExplainableAIEngine

router = APIRouter()
ai_engine = ExplainableAIEngine()


class VulnerabilityResponse(BaseModel):
    """Vulnerability response model."""
    id: UUID
    project_id: UUID
    project_name: Optional[str] = None
    scan_id: Optional[UUID]
    title: str
    description: str
    severity: str
    status: str
    cvss_score: Optional[float]
    cwe_id: Optional[str]
    cve_id: Optional[str]
    file_path: Optional[str]
    line_number: Optional[str]
    component: Optional[str]
    attack_scenario: Optional[str]
    impact: Optional[str]
    created_at: str

    class Config:
        from_attributes = True

    @model_validator(mode='before')
    @classmethod
    def convert_enums_and_datetimes(cls, data):
        """Convert enums and datetimes to strings for proper serialization."""
        from datetime import datetime
        
        if hasattr(data, '__dict__'):
            # Handle SQLAlchemy model instance
            data_dict = {}
            for key, value in data.__dict__.items():
                if not key.startswith('_'):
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
            if 'severity' in data and hasattr(data['severity'], 'value'):
                data['severity'] = data['severity'].value
            if 'status' in data and hasattr(data['status'], 'value'):
                data['status'] = data['status'].value
            if 'created_at' in data and isinstance(data['created_at'], datetime):
                data['created_at'] = data['created_at'].isoformat()
        return data


class VulnerabilityUpdate(BaseModel):
    """Vulnerability update model."""
    status: Optional[VulnerabilityStatus] = None
    title: Optional[str] = None
    description: Optional[str] = None


@router.get("", response_model=List[VulnerabilityResponse])
async def list_vulnerabilities(
    project_id: Optional[UUID] = None,
    severity: Optional[VulnerabilitySeverity] = None,
    status: Optional[VulnerabilityStatus] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List vulnerabilities."""
    from app.models.project import Project
    
    query = db.query(Vulnerability)
    
    if project_id:
        query = query.filter(Vulnerability.project_id == project_id)
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    if status:
        query = query.filter(Vulnerability.status == status)
    
    vulnerabilities = query.offset(skip).limit(limit).all()
    
    # Get project names for each vulnerability
    project_ids = {v.project_id for v in vulnerabilities}
    projects = {p.id: p.name for p in db.query(Project).filter(Project.id.in_(project_ids)).all()} if project_ids else {}
    
    # Create response with project names
    response = []
    for vuln in vulnerabilities:
        vuln_dict = VulnerabilityResponse.model_validate(vuln).model_dump()
        vuln_dict['project_name'] = projects.get(vuln.project_id)
        response.append(VulnerabilityResponse.model_validate(vuln_dict))
    
    return response


@router.get("/{vulnerability_id}", response_model=VulnerabilityResponse)
async def get_vulnerability(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a vulnerability by ID."""
    from app.models.project import Project
    
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    # Get project name
    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    vuln_dict = VulnerabilityResponse.model_validate(vulnerability).model_dump()
    vuln_dict['project_name'] = project.name if project else None
    
    return VulnerabilityResponse.model_validate(vuln_dict)


@router.get("/{vulnerability_id}/explain")
async def explain_vulnerability(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get explainable AI explanation for a vulnerability."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    explanation = ai_engine.explain_vulnerability(vulnerability)
    return explanation


@router.put("/{vulnerability_id}", response_model=VulnerabilityResponse)
async def update_vulnerability(
    vulnerability_id: UUID,
    vuln_data: VulnerabilityUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Update a vulnerability."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    update_data = vuln_data.dict(exclude_unset=True)
    for field, value in update_data.items():
        setattr(vulnerability, field, value)
    
    db.commit()
    db.refresh(vulnerability)
    return vulnerability

