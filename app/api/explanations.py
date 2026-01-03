"""
LLM Explanation Enhancement API endpoints.

Provides endpoints to enhance scan results and vulnerabilities with
AI-generated explanations while maintaining audit safety.
"""

from __future__ import annotations

from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.user import UserRole
from app.models.scan import ScanResult
from app.models.vulnerability import Vulnerability
from app.services.scanner.llm_explanation_enhancer import LLMExplanationEnhancer


router = APIRouter(prefix="/explanations", tags=["explanations"])


# =========================================================
# Request/Response Models
# =========================================================

class EnhancedExplanationResponse(BaseModel):
    explanation: str
    attack_scenario: Optional[str] = None
    impact: Optional[str] = None
    compliance_refs: list[str] = []
    remediation_guidance: Optional[str] = None
    enhanced: bool
    generated_by: str
    disclaimer: str
    iso21434_evidence_tags: list[str] = []


class ResponsibleAIPolicyResponse(BaseModel):
    policy_name: str
    generated_at_utc: str
    principles: list[str]
    risk_controls: list[str]
    compliance_alignment: list[str]
    audit_statement: str


# =========================================================
# API Endpoints
# =========================================================

@router.post("/scan-result/{scan_result_id}", response_model=EnhancedExplanationResponse)
async def enhance_scan_result(
    scan_result_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Enhance a scan result explanation using LLM (if available).
    
    This endpoint provides AI-generated explanations for better human understanding.
    The LLM does NOT detect vulnerabilities or modify severity/confidence.
    """
    scan_result = db.query(ScanResult).filter(ScanResult.id == scan_result_id).first()
    
    if not scan_result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan result not found"
        )
    
    enhancer = LLMExplanationEnhancer(db=db)
    enhanced = enhancer.enhance_scan_result_explanation(scan_result)
    
    return EnhancedExplanationResponse(**enhanced)


@router.post("/vulnerability/{vulnerability_id}", response_model=EnhancedExplanationResponse)
async def enhance_vulnerability(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Enhance a vulnerability explanation using LLM (if available).
    
    This endpoint provides AI-generated explanations for better human understanding.
    The LLM does NOT detect vulnerabilities or modify severity/confidence.
    """
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    enhancer = LLMExplanationEnhancer(db=db)
    enhanced = enhancer.enhance_vulnerability_explanation(vulnerability)
    
    return EnhancedExplanationResponse(**enhanced)


@router.get("/responsible-ai-policy", response_model=ResponsibleAIPolicyResponse)
async def get_responsible_ai_policy(
    current_user: dict = Depends(get_current_user)
):
    """
    Get the Responsible AI policy document for audit purposes.
    
    This policy document explains how LLMs are used in the platform
    and ensures compliance with ISO/SAE 21434 expectations.
    """
    enhancer = LLMExplanationEnhancer()
    policy = enhancer.generate_responsible_ai_policy()
    
    return ResponsibleAIPolicyResponse(**policy)


@router.post("/scan-result/{scan_result_id}/cybersecurity-case")
async def export_for_cybersecurity_case(
    scan_result_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.AUDITOR.value]))
):
    """
    Export enhanced explanation in a format suitable for ISO 21434 Cybersecurity Case.
    
    This endpoint returns a structured artifact that can be included in
    audit-ready evidence packs.
    """
    scan_result = db.query(ScanResult).filter(ScanResult.id == scan_result_id).first()
    
    if not scan_result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan result not found"
        )
    
    enhancer = LLMExplanationEnhancer(db=db)
    enhanced = enhancer.enhance_scan_result_explanation(scan_result)
    case_artifact = enhancer.export_for_cybersecurity_case(enhanced)
    
    return case_artifact

