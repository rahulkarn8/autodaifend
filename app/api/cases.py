"""Cybersecurity Case Builder API endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID
from pydantic import BaseModel, Field

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.user import UserRole
from app.models.project import Project
from app.models.case import Case, CaseStatus, ArgumentType, WorkProductType
from app.services.case.case_builder import CaseBuilder

router = APIRouter(prefix="/cases", tags=["cases"])


# Pydantic models
class CaseCreate(BaseModel):
    """Case creation model."""
    project_id: UUID
    title: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = None
    case_type: str = "compliance_audit"
    target_standard: Optional[str] = None
    target_clause: Optional[str] = None
    case_scope: Optional[str] = None


class CaseResponse(BaseModel):
    """Case response model."""
    id: str
    project_id: str
    title: str
    description: Optional[str]
    case_type: Optional[str]
    status: str
    target_standard: Optional[str]
    target_clause: Optional[str]
    case_scope: Optional[str]
    suppliers: Optional[List[dict]]
    work_products: Optional[List[dict]]
    created_at: str
    updated_at: str
    created_by: Optional[str]
    
    class Config:
        from_attributes = True


class EvidenceSource(BaseModel):
    """Evidence source model."""
    work_product_type: str
    work_product_id: str
    evidence_summary: Optional[str] = None
    evidence_extract: Optional[str] = None
    link_type: str = "supports"
    relevance: str = "high"
    supplier_id: Optional[str] = None


class SupplierCase(BaseModel):
    """Supplier case model."""
    supplier_id: str
    supplier_name: str
    arguments: Optional[List[dict]] = []
    evidence: List[dict]


class WorkProductLink(BaseModel):
    """Work product link model."""
    work_product_type: str
    work_product_id: str
    argument_id: Optional[str] = None
    link_type: str = "supports"
    evidence_extract: Optional[str] = None
    relevance: str = "high"
    supplier_id: Optional[str] = None


@router.post("", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def create_case(
    case_data: CaseCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Create a new cybersecurity case."""
    project = db.query(Project).filter(Project.id == case_data.project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    case_builder = CaseBuilder(db)
    case = case_builder.create_case(
        project,
        case_data.title,
        case_data.description,
        case_data.case_type,
        case_data.target_standard,
        case_data.target_clause,
        case_data.case_scope,
        current_user.get("username")
    )
    
    return CaseResponse(
        id=str(case.id),
        project_id=str(case.project_id),
        title=case.title,
        description=case.description,
        case_type=case.case_type,
        status=case.status.value,
        target_standard=case.target_standard,
        target_clause=case.target_clause,
        case_scope=case.case_scope,
        suppliers=case.suppliers,
        work_products=case.work_products,
        created_at=case.created_at.isoformat() if case.created_at else "",
        updated_at=case.updated_at.isoformat() if case.updated_at else "",
        created_by=case.created_by
    )


@router.post("/from-compliance", response_model=CaseResponse, status_code=status.HTTP_201_CREATED)
async def build_case_from_compliance(
    project_id: UUID,
    case_title: str,
    standard: str,
    clause_id: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Build a case automatically from compliance evidence."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    case_builder = CaseBuilder(db)
    case = case_builder.build_case_from_compliance(project, case_title, standard, clause_id)
    
    return CaseResponse(
        id=str(case.id),
        project_id=str(case.project_id),
        title=case.title,
        description=case.description,
        case_type=case.case_type,
        status=case.status.value,
        target_standard=case.target_standard,
        target_clause=case.target_clause,
        case_scope=case.case_scope,
        suppliers=case.suppliers,
        work_products=case.work_products,
        created_at=case.created_at.isoformat() if case.created_at else "",
        updated_at=case.updated_at.isoformat() if case.updated_at else "",
        created_by=case.created_by
    )


@router.get("", response_model=List[CaseResponse])
async def list_cases(
    project_id: Optional[UUID] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List all cases, optionally filtered by project or status."""
    query = db.query(Case)
    
    if project_id:
        query = query.filter(Case.project_id == project_id)
    
    if status:
        try:
            status_enum = CaseStatus(status)
            query = query.filter(Case.status == status_enum)
        except ValueError:
            pass
    
    cases = query.all()
    
    return [
        CaseResponse(
            id=str(case.id),
            project_id=str(case.project_id),
            title=case.title,
            description=case.description,
            case_type=case.case_type,
            status=case.status.value,
            target_standard=case.target_standard,
            target_clause=case.target_clause,
            case_scope=case.case_scope,
            suppliers=case.suppliers,
            work_products=case.work_products,
            created_at=case.created_at.isoformat() if case.created_at else "",
            updated_at=case.updated_at.isoformat() if case.updated_at else "",
            created_by=case.created_by
        )
        for case in cases
    ]


@router.get("/{case_id}", response_model=dict)
async def get_case(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a case with full structure including argumentation tree."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    case_builder = CaseBuilder(db)
    case_structure = case_builder.get_case_structure(case)
    
    return case_structure


@router.post("/{case_id}/link-work-product")
async def link_work_product(
    case_id: UUID,
    link_data: WorkProductLink,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Link a work product to a case argument."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    case_builder = CaseBuilder(db)
    result = case_builder.link_work_product_to_case(
        case,
        link_data.work_product_type,
        link_data.work_product_id,
        link_data.argument_id,
        link_data.link_type,
        link_data.evidence_extract,
        link_data.relevance,
        link_data.supplier_id
    )
    
    # Refresh case to get updated work products
    db.refresh(case)
    
    # Return updated case structure
    case_structure = case_builder.get_case_structure(case)
    return case_structure


@router.post("/{case_id}/add-supplier-evidence")
async def add_supplier_evidence(
    case_id: UUID,
    supplier_id: str,
    supplier_name: str,
    evidence: List[dict],
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Add evidence from a supplier to the case."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    case_builder = CaseBuilder(db)
    result = case_builder.add_supplier_evidence(case, supplier_id, supplier_name, evidence)
    
    return result


@router.post("/{case_id}/stitch-suppliers")
async def stitch_suppliers(
    case_id: UUID,
    supplier_cases: List[SupplierCase],
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Stitch multiple supplier cases together."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    # Convert Pydantic models to dicts
    supplier_cases_dict = [
        {
            "supplier_id": sc.supplier_id,
            "supplier_name": sc.supplier_name,
            "arguments": sc.arguments,
            "evidence": sc.evidence
        }
        for sc in supplier_cases
    ]
    
    case_builder = CaseBuilder(db)
    result = case_builder.stitch_suppliers(case, supplier_cases_dict)
    
    return result


@router.get("/{case_id}/export")
async def export_case(
    case_id: UUID,
    format: str = "json",
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Export a case in specified format."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    case_builder = CaseBuilder(db)
    exported = case_builder.export_case(case, format)
    
    return exported


@router.patch("/{case_id}/status")
async def update_case_status(
    case_id: UUID,
    new_status: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value]))
):
    """Update case status."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    try:
        status_enum = CaseStatus(new_status)
        case.status = status_enum
        
        # Update metadata based on status
        if new_status == "approved":
            case.approved_by = current_user.get("username")
        elif new_status == "review":
            case.reviewed_by = current_user.get("username")
        
        db.commit()
        
        return {"case_id": str(case.id), "status": case.status.value}
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid status: {new_status}"
        )


@router.delete("/{case_id}")
async def delete_case(
    case_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value]))
):
    """Delete a case."""
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Case not found"
        )
    
    db.delete(case)
    db.commit()
    
    return {"message": "Case deleted successfully"}

