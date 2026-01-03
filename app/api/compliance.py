"""Compliance checking endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from pydantic import BaseModel
from uuid import UUID
from datetime import datetime
from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.project import Project
from app.models.compliance import ComplianceStandard, ComplianceCheck, ComplianceStatus
from app.models.user import UserRole
from app.services.compliance.engine import ComplianceEngine
from app.services.explainable_ai.engine import ExplainableAIEngine

router = APIRouter()
ai_engine = ExplainableAIEngine()


class ComplianceCheckResponse(BaseModel):
    """Compliance check response model."""
    id: UUID
    project_id: UUID
    status: str
    compliance_score: float
    evidence: Optional[dict]
    findings: Optional[list]
    gaps: Optional[list]
    clause_mapping: Optional[dict]
    created_at: str

    class Config:
        from_attributes = True


class ComplianceScorecardResponse(BaseModel):
    """Compliance scorecard response model."""
    project_id: str
    project_name: str
    standards: dict


@router.post("/check", response_model=List[ComplianceCheckResponse])
async def check_compliance(
    project_id: UUID,
    standard: ComplianceStandard,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.AUDITOR.value, UserRole.COMPLIANCE_OFFICER.value]))
):
    """Perform compliance check for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ComplianceEngine(db)
    checks = engine.check_compliance(project, standard)
    
    # Save checks to database
    for check in checks:
        db.add(check)
    db.commit()
    
    return checks


@router.get("/scorecard/{project_id}", response_model=ComplianceScorecardResponse)
async def get_compliance_scorecard(
    project_id: UUID,
    standards: Optional[List[ComplianceStandard]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get compliance scorecard for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ComplianceEngine(db)
    if standards is None:
        standards = list(ComplianceStandard)
    
    scorecard = engine.generate_compliance_scorecard(project, standards)
    return scorecard


@router.get("/checks", response_model=List[ComplianceCheckResponse])
async def list_compliance_checks(
    project_id: Optional[UUID] = None,
    standard: Optional[ComplianceStandard] = None,
    status: Optional[ComplianceStatus] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List compliance checks."""
    query = db.query(ComplianceCheck)
    
    if project_id:
        query = query.filter(ComplianceCheck.project_id == project_id)
    if standard:
        # Filter by standard in clause_mapping
        pass  # Would need JSON query
    if status:
        query = query.filter(ComplianceCheck.status == status)
    
    checks = query.offset(skip).limit(limit).all()
    return checks


@router.get("/checks/{check_id}/explain")
async def explain_compliance_check(
    check_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get explainable AI explanation for a compliance check."""
    check = db.query(ComplianceCheck).filter(ComplianceCheck.id == check_id).first()
    if not check:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance check not found"
        )
    
    explanation = ai_engine.explain_compliance_check(check)
    return explanation


@router.get("/clauses/{clause_id}/evidence")
async def get_clause_evidence(
    project_id: UUID,
    clause_id: str,
    standard: ComplianceStandard,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get comprehensive evidence for a specific compliance clause."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    engine = ComplianceEngine(db)
    evidence = engine.get_clause_evidence(project, clause_id, standard)
    
    return evidence


@router.get("/checks/{check_id}/evidence-bundle")
async def get_evidence_bundle(
    check_id: UUID,
    include_files: bool = False,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get complete evidence bundle for a compliance check (audit-ready)."""
    check = db.query(ComplianceCheck).filter(ComplianceCheck.id == check_id).first()
    if not check:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Compliance check not found"
        )
    
    engine = ComplianceEngine(db)
    bundle = engine.create_evidence_bundle(check, include_files)
    
    return bundle


@router.get("/clauses")
async def list_clauses(
    standard: ComplianceStandard,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List all clauses for a compliance standard."""
    from app.services.compliance.clause_mapper import ClauseMapper
    mapper = ClauseMapper()
    clauses = mapper.get_all_clauses(standard)
    
    return {
        "standard": standard.value,
        "total_clauses": len(clauses),
        "clauses": clauses
    }


@router.post("/enforce/{project_id}")
async def enforce_compliance(
    project_id: UUID,
    action: str,  # 'release', 'deploy', 'scan', 'update'
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Enforce compliance policy before allowing an action."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.services.compliance.enforcement import ComplianceEnforcementEngine
    engine = ComplianceEnforcementEngine(db)
    
    allowed, result = engine.enforce_compliance_policy(project, action, standard)
    
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "message": f"Action '{action}' blocked due to compliance violations",
                "violations": result.get("violations", []),
                "gates_checked": result.get("gates_checked", [])
            }
        )
    
    return result


@router.get("/gate/{project_id}")
async def check_compliance_gate(
    project_id: UUID,
    gate_type: str,  # 'project_initiation', 'security_requirements', 'tara_completion', etc.
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Check a specific compliance gate for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.services.compliance.enforcement import ComplianceEnforcementEngine, ComplianceGateType
    engine = ComplianceEnforcementEngine(db)
    
    try:
        gate_type_enum = ComplianceGateType(gate_type)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid gate type: {gate_type}"
        )
    
    passed, details = engine.check_compliance_gate(project, gate_type_enum, standard)
    
    return {
        "gate_type": gate_type,
        "passed": passed,
        "details": details
    }


@router.get("/status/{project_id}")
async def get_compliance_status(
    project_id: UUID,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get comprehensive compliance status for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.services.compliance.enforcement import ComplianceEnforcementEngine
    engine = ComplianceEnforcementEngine(db)
    
    status = engine.get_compliance_status(project, standard)
    return status


@router.get("/monitor/{project_id}")
async def monitor_compliance(
    project_id: UUID,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Monitor project for compliance violations."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.services.compliance.monitor import ComplianceMonitor
    monitor = ComplianceMonitor(db)
    
    report = monitor.monitor_project(project, standard)
    return report


@router.get("/alerts")
async def get_compliance_alerts(
    project_id: Optional[UUID] = None,
    severity: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get compliance alerts for projects."""
    from app.services.compliance.monitor import ComplianceMonitor
    monitor = ComplianceMonitor(db)
    
    alerts = monitor.get_compliance_alerts(
        str(project_id) if project_id else None,
        severity
    )
    
    return {
        "alerts": alerts,
        "total": len(alerts),
        "critical": len([a for a in alerts if a.get("severity") == "critical"]),
        "high": len([a for a in alerts if a.get("severity") == "high"])
    }


# ============================================================================
# ClauseMapper v2 - OEM Audit Grade Endpoints
# ============================================================================

@router.post("/v2/map-with-tara")
async def map_with_tara_traceability(
    vulnerability_id: UUID,
    threat_id: Optional[UUID] = None,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Map vulnerability to clauses with TARA and Attack Tree traceability."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    from app.models.vulnerability import Vulnerability
    from app.models.threat import Threat
    
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability not found"
        )
    
    threat = None
    attack_tree = None
    if threat_id:
        threat = db.query(Threat).filter(Threat.id == threat_id).first()
        if threat and threat.attack_tree_id:
            from app.models.threat import AttackTree
            attack_tree = db.query(AttackTree).filter(AttackTree.id == threat.attack_tree_id).first()
    
    mapper = ClauseMapperV2(db)
    clauses = mapper.map_with_tara_traceability(
        vulnerability, threat, attack_tree, standard
    )
    
    return {
        "vulnerability_id": str(vulnerability_id),
        "threat_id": str(threat_id) if threat_id else None,
        "standard": standard.value,
        "clauses": clauses,
        "mapper_version": mapper.VERSION,
        "audit_grade": mapper.AUDIT_GRADE
    }


@router.post("/v2/justification")
async def generate_clause_justification(
    clause_id: str,
    standard: ComplianceStandard,
    vulnerability_id: Optional[UUID] = None,
    threat_id: Optional[UUID] = None,
    use_llm: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Generate LLM-based clause justification (auditor-friendly)."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    from app.models.vulnerability import Vulnerability
    from app.models.threat import Threat
    
    mapper = ClauseMapperV2(db)
    
    # Get clause info
    clauses = mapper.get_all_clauses(standard)
    clause = next((c for c in clauses if c["clause_id"] == clause_id), None)
    if not clause:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Clause {clause_id} not found for standard {standard.value}"
        )
    
    vulnerability = None
    if vulnerability_id:
        vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    
    threat = None
    if threat_id:
        threat = db.query(Threat).filter(Threat.id == threat_id).first()
    
    justification = mapper.generate_clause_justification(
        clause, vulnerability, threat, use_llm=use_llm
    )
    
    return {
        "clause_id": clause_id,
        "standard": standard.value,
        "justification": justification,
        "generated_at": justification.get("timestamp", datetime.utcnow().isoformat())
    }


@router.post("/v2/unece-r155-evidence")
async def generate_unece_r155_evidence(
    clause_id: str,
    project_id: UUID,
    format: str = "json",  # "json" or "pdf"
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.AUDITOR.value, UserRole.COMPLIANCE_OFFICER.value]))
):
    """Generate UNECE R155 evidence report (PDF/JSON)."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    from app.models.compliance import ComplianceCheck
    from app.models.vulnerability import Vulnerability
    from app.models.scan import ScanResult
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    
    # Collect evidence items
    evidence_items = []
    
    # Get compliance checks for this clause
    checks = db.query(ComplianceCheck).filter(
        ComplianceCheck.project_id == project_id
    ).all()
    
    for check in checks:
        if check.clause_mapping and check.clause_mapping.get("clause_id") == clause_id:
            evidence_items.append({
                "type": "compliance_check",
                "id": str(check.id),
                "status": check.status.value,
                "compliance_score": check.compliance_score,
                "findings": check.findings,
                "gaps": check.gaps,
                "timestamp": check.created_at.isoformat() if hasattr(check.created_at, 'isoformat') else str(check.created_at)
            })
    
    # Get vulnerabilities mapped to this clause
    vulnerabilities = db.query(Vulnerability).filter(
        Vulnerability.project_id == project_id
    ).all()
    
    for vuln in vulnerabilities:
        mapped_clauses = mapper.map_vulnerability_to_clauses(
            vuln, ComplianceStandard.UNECE_R155
        )
        if any(c["clause_id"] == clause_id for c in mapped_clauses):
            evidence_items.append({
                "type": "vulnerability",
                "id": str(vuln.id),
                "title": vuln.title,
                "severity": vuln.severity.value,
                "status": vuln.status.value,
                "cwe_id": vuln.cwe_id,
                "cvss_score": vuln.cvss_score,
                "timestamp": vuln.created_at.isoformat() if hasattr(vuln.created_at, 'isoformat') else str(vuln.created_at)
            })
    
    # Generate evidence report
    evidence_report = mapper.generate_unece_r155_evidence(
        clause_id, str(project_id), evidence_items, format=format
    )
    
    return evidence_report


@router.get("/v2/heatmap/{project_id}")
async def get_compliance_heatmap(
    project_id: UUID,
    standards: Optional[List[ComplianceStandard]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get compliance heatmap data for dashboard visualization."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    from app.services.compliance.engine import ComplianceEngine
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    engine = ComplianceEngine(db)
    
    # Generate base heatmap structure
    heatmap_data = mapper.generate_compliance_heatmap_data(
        str(project_id), standards
    )
    
    # Populate with actual compliance scores
    if standards is None:
        standards = [ComplianceStandard.ISO_SAE_21434, ComplianceStandard.UNECE_R155]
    
    for standard in standards:
        standard_key = standard.value
        if standard_key in heatmap_data["standards"]:
            clauses = heatmap_data["standards"][standard_key]["clauses"]
            
            # Get compliance checks for this project and standard
            from app.models.compliance import ComplianceCheck
            checks = db.query(ComplianceCheck).filter(
                ComplianceCheck.project_id == project_id
            ).all()
            
            for clause_data in clauses:
                clause_id = clause_data["clause_id"]
                
                # Find relevant checks
                relevant_checks = [
                    c for c in checks
                    if c.clause_mapping and c.clause_mapping.get("clause_id") == clause_id
                ]
                
                if relevant_checks:
                    # Calculate average compliance score
                    avg_score = sum(c.compliance_score for c in relevant_checks) / len(relevant_checks)
                    clause_data["compliance_score"] = avg_score
                    clause_data["status"] = "compliant" if avg_score >= 0.8 else "non_compliant" if avg_score < 0.5 else "partial"
                    clause_data["evidence_count"] = len(relevant_checks)
                    clause_data["last_updated"] = max(
                        (c.updated_at.isoformat() if hasattr(c.updated_at, 'isoformat') else str(c.updated_at))
                        for c in relevant_checks
                    )
                
                # Count vulnerabilities
                from app.models.vulnerability import Vulnerability
                vulns = db.query(Vulnerability).filter(
                    Vulnerability.project_id == project_id
                ).all()
                
                mapped_vulns = []
                for vuln in vulns:
                    mapped = mapper.map_vulnerability_to_clauses(vuln, standard)
                    if any(c["clause_id"] == clause_id for c in mapped):
                        mapped_vulns.append(vuln)
                
                clause_data["vulnerability_count"] = len(mapped_vulns)
                
                # Count threats
                from app.models.threat import Threat
                threats = db.query(Threat).filter(
                    Threat.project_id == project_id
                ).all()
                clause_data["threat_count"] = len(threats)  # Simplified - could be more specific
    
    return heatmap_data


@router.post("/v2/tuv-audit-pdf")
async def generate_tuv_audit_pdf(
    project_id: UUID,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    supplier_info: Optional[Dict[str, Any]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.AUDITOR.value, UserRole.COMPLIANCE_OFFICER.value]))
):
    """Generate TÜV-style audit sample PDF."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    pdf_path = mapper.generate_tuv_audit_pdf(
        str(project_id), project.name, standard, supplier_info
    )
    
    return {
        "pdf_path": pdf_path,
        "download_url": f"/api/v1/reports/download?path={pdf_path}",
        "generated_at": datetime.utcnow().isoformat()
    }


@router.get("/v2/kpis/{project_id}")
async def get_exec_kpis(
    project_id: UUID,
    standards: Optional[List[ComplianceStandard]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get executive-grade KPIs from compliance heatmap data."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    
    # Get heatmap data
    heatmap_data = mapper.generate_compliance_heatmap_data(
        str(project_id), standards
    )
    
    # Populate heatmap (simplified - would use actual compliance engine)
    # ... (same population logic as heatmap endpoint)
    
    # Generate KPIs
    kpis = mapper.generate_exec_kpis(heatmap_data)
    
    return kpis


@router.post("/v2/work-products/{clause_id}")
async def get_clause_work_products(
    clause_id: str,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get ISO 21434 work products for a compliance clause."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    
    mapper = ClauseMapperV2(db)
    work_products = mapper.map_clause_to_work_products(clause_id)
    
    return {
        "clause_id": clause_id,
        "standard": standard.value,
        "work_products": work_products
    }


@router.post("/v2/self-healing/{project_id}")
async def trigger_self_healing_compliance(
    project_id: UUID,
    clause_id: str,
    standard: ComplianceStandard = ComplianceStandard.ISO_SAE_21434,
    max_iterations: int = 3,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Trigger self-healing compliance loop for a specific clause."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    loop_results = mapper.self_healing_compliance_loop(
        str(project_id), clause_id, standard, max_iterations
    )
    
    return loop_results


@router.post("/v2/supplier-responsibility")
async def model_supplier_responsibility(
    project_id: UUID,
    supplier_info: Dict[str, Any],
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Model supplier responsibility for compliance work products."""
    from app.services.compliance.clause_mapper_v2 import ClauseMapperV2
    from app.services.compliance.work_product_mapper import ISO21434WorkProductMapper
    
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    mapper = ClauseMapperV2(db)
    wp_mapper = ISO21434WorkProductMapper()
    
    # Get all work products
    all_wps = wp_mapper.get_all_work_products()
    
    # Model responsibility
    responsibility_matrix = []
    for wp in all_wps:
        responsibility_level = supplier_info.get(f"{wp['id']}_responsibility", "shared")
        matrix_entry = {
            "work_product_id": wp["id"],
            "work_product_name": wp["name"],
            "supplier_responsibility": responsibility_level,
            "oem_responsibility": "review" if responsibility_level == "primary" else "primary",
            "status": "pending"
        }
        responsibility_matrix.append(matrix_entry)
    
    return {
        "project_id": str(project_id),
        "supplier_name": supplier_info.get("name", "Unknown"),
        "responsibility_matrix": responsibility_matrix,
        "generated_at": datetime.utcnow().isoformat()
    }

