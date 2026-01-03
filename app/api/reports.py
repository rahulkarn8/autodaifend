"""Reporting endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from typing import Optional, List
from uuid import UUID
from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.project import Project
from app.models.compliance import ComplianceStandard
from app.models.user import UserRole
from app.services.reporting.engine import ReportingEngine
from app.services.reporting.user_manual_generator import UserManualGenerator
from datetime import datetime

router = APIRouter()


@router.get("/comprehensive/{project_id}")
async def generate_comprehensive_report(
    project_id: UUID,
    include_heatmap: bool = True,
    include_scorecard: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate a comprehensive PDF report."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ReportingEngine(db)
    filepath = engine.generate_comprehensive_report(project, include_heatmap, include_scorecard)
    
    return FileResponse(
        filepath,
        media_type="application/pdf",
        filename=f"report_{project.name}.pdf"
    )


@router.get("/heatmap/{project_id}")
async def generate_risk_heatmap(
    project_id: UUID,
    output_format: str = "png",
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate a risk heatmap visualization."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ReportingEngine(db)
    filepath = engine.generate_risk_heatmap_image(project, output_format)
    
    media_type = "image/png" if output_format == "png" else "image/jpeg"
    return FileResponse(
        filepath,
        media_type=media_type,
        filename=f"heatmap_{project.name}.{output_format}"
    )


@router.get("/scorecard/{project_id}")
async def get_compliance_scorecard(
    project_id: UUID,
    standards: Optional[List[ComplianceStandard]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get compliance scorecard."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ReportingEngine(db)
    scorecard = engine.generate_compliance_scorecard(project, standards)
    
    return scorecard


@router.get("/compliance/{project_id}")
async def generate_compliance_report(
    project_id: UUID,
    standard: ComplianceStandard,
    format: str = "pdf",
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate a compliance report for a specific standard with compliance scores."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Ensure project name is loaded
    db.refresh(project)
    if not project.name:
        # Fallback to project ID if name is missing
        project.name = f"Project {str(project.id)[:8]}"
    
    engine = ReportingEngine(db)
    
    if format.lower() == "pdf":
        filepath = engine.generate_compliance_report_pdf(project, standard)
        return FileResponse(
            filepath,
            media_type="application/pdf",
            filename=f"compliance_{standard.value}_{project.name}.pdf"
        )
    elif format.lower() in ["xlsx", "excel"]:
        filepath = engine.generate_compliance_report_excel(project, standard)
        return FileResponse(
            filepath,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            filename=f"compliance_{standard.value}_{project.name}.xlsx"
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format: {format}. Supported formats: pdf, xlsx"
        )


@router.get("/compliance/all/{project_id}")
async def generate_all_compliance_reports(
    project_id: UUID,
    format: str = "pdf",
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate a comprehensive compliance report covering all standards."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Ensure project name is loaded
    db.refresh(project)
    if not project.name:
        # Fallback to project ID if name is missing
        project.name = f"Project {str(project.id)[:8]}"
    
    engine = ReportingEngine(db)
    
    if format.lower() == "pdf":
        filepath = engine.generate_all_compliance_report_pdf(project)
        return FileResponse(
            filepath,
            media_type="application/pdf",
            filename=f"compliance_all_standards_{project.name}.pdf"
        )
    elif format.lower() in ["xlsx", "excel"]:
        filepath = engine.generate_all_compliance_report_excel(project)
        return FileResponse(
            filepath,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            filename=f"compliance_all_standards_{project.name}.xlsx"
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format: {format}. Supported formats: pdf, xlsx"
        )


@router.get("/user-manual")
async def generate_user_manual(
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate the comprehensive user manual PDF with Daifend AI Corp branding."""
    generator = UserManualGenerator()
    filepath = generator.generate_manual()
    
    return FileResponse(
        filepath,
        media_type="application/pdf",
        filename=f"Auto_Daifend_User_Manual_{datetime.now().strftime('%Y%m%d')}.pdf"
    )

