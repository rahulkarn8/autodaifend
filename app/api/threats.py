"""Threat modeling and TARA endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, model_validator
from uuid import UUID
from datetime import datetime
from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.models.project import Project
from app.models.threat import Threat, ThreatLevel, ThreatStatus
from app.models.user import UserRole
from app.services.threat.tara import TARAEngine
from app.services.threat.v2x_threats import V2XThreatModule
from app.services.threat.ota_threats import OTAThreatModule
from app.services.explainable_ai.engine import ExplainableAIEngine

router = APIRouter()
ai_engine = ExplainableAIEngine()
v2x_module = V2XThreatModule()
ota_module = OTAThreatModule()


class ThreatResponse(BaseModel):
    """Threat response model."""
    id: UUID
    project_id: UUID
    project_name: Optional[str] = None  # Project name for display
    title: str
    description: str
    threat_level: str
    status: str
    damage_scenario: Optional[str] = None
    attack_path: Optional[str] = None
    risk_score: Optional[float] = None
    affected_components: Optional[list] = None
    attack_vector: Optional[str] = None
    attacker_profile: Optional[str] = None
    ai_explanation: Optional[str] = None
    mitigation_strategies: Optional[list] = None
    threat_id: Optional[str] = None
    created_at: str

    class Config:
        from_attributes = True

    @model_validator(mode='before')
    @classmethod
    def convert_enums_and_datetimes(cls, data):
        """Convert enums and datetimes to strings for proper serialization."""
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
                    # Handle UUID
                    elif hasattr(value, '__str__') and 'UUID' in str(type(value)):
                        data_dict[key] = str(value)
                    else:
                        data_dict[key] = value
            # Ensure threat_id is included if present
            if hasattr(data, 'threat_id') and 'threat_id' not in data_dict:
                data_dict['threat_id'] = getattr(data, 'threat_id', None)
            return data_dict
        # Handle dict input
        elif isinstance(data, dict):
            if 'threat_level' in data and hasattr(data['threat_level'], 'value'):
                data['threat_level'] = data['threat_level'].value
            if 'status' in data and hasattr(data['status'], 'value'):
                data['status'] = data['status'].value
            if 'created_at' in data and isinstance(data['created_at'], datetime):
                data['created_at'] = data['created_at'].isoformat()
        return data


@router.post("/analyze", response_model=List[ThreatResponse])
async def analyze_threats(
    project_id: UUID,
    configuration: Optional[Dict[str, Any]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.TARA_ANALYST.value]))
):
    """Perform TARA analysis and generate threats using the new production-grade TARA engine."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    # Get vulnerabilities and scan results
    vulnerabilities = list(project.vulnerabilities) if hasattr(project, 'vulnerabilities') else []
    scan_results = []
    for scan in project.scans:
        scan_results.extend(scan.results)
    
    # Use new run_full_tara method
    engine = TARAEngine(output_dir=f"./tara_artifacts/{project_id}")
    threats = engine.run_full_tara(
        project=project,
        vulnerabilities=vulnerabilities,
        scan_results=scan_results,
        configuration=configuration
    )
    
    # Save threats to database
    try:
        for threat in threats:
            db.add(threat)
        db.commit()
        
        # Refresh to get IDs
        for threat in threats:
            db.refresh(threat)
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to save threats to database: {str(e)}"
        )
    
    return threats


@router.get("", response_model=List[ThreatResponse])
async def list_threats(
    project_id: Optional[UUID] = None,
    threat_level: Optional[ThreatLevel] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List threats."""
    from sqlalchemy.orm import joinedload
    
    query = db.query(Threat).options(joinedload(Threat.project))
    
    if project_id:
        query = query.filter(Threat.project_id == project_id)
    if threat_level:
        query = query.filter(Threat.threat_level == threat_level)
    
    threats = query.offset(skip).limit(limit).all()
    
    # Convert to response format with project name
    result = []
    for threat in threats:
        threat_dict = {
            "id": threat.id,
            "project_id": threat.project_id,
            "project_name": threat.project.name if threat.project else None,
            "title": threat.title,
            "description": threat.description,
            "threat_level": threat.threat_level.value if hasattr(threat.threat_level, 'value') else str(threat.threat_level),
            "status": threat.status.value if hasattr(threat.status, 'value') else str(threat.status),
            "damage_scenario": threat.damage_scenario,
            "attack_path": threat.attack_path,
            "risk_score": threat.risk_score,
            "affected_components": threat.affected_components,
            "attack_vector": threat.attack_vector,
            "attacker_profile": threat.attacker_profile,
            "ai_explanation": threat.ai_explanation,
            "mitigation_strategies": threat.mitigation_strategies,
            "threat_id": threat.threat_id,
            "created_at": threat.created_at.isoformat() if threat.created_at else "",
        }
        result.append(ThreatResponse(**threat_dict))
    
    return result


@router.get("/{threat_id}", response_model=ThreatResponse)
async def get_threat(
    threat_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a threat by ID."""
    from sqlalchemy.orm import joinedload
    
    threat = db.query(Threat).options(joinedload(Threat.project)).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat not found"
        )
    
    # Convert to response format with project name
    threat_dict = {
        "id": threat.id,
        "project_id": threat.project_id,
        "project_name": threat.project.name if threat.project else None,
        "title": threat.title,
        "description": threat.description,
        "threat_level": threat.threat_level.value if hasattr(threat.threat_level, 'value') else str(threat.threat_level),
        "status": threat.status.value if hasattr(threat.status, 'value') else str(threat.status),
        "damage_scenario": threat.damage_scenario,
        "attack_path": threat.attack_path,
        "risk_score": threat.risk_score,
        "affected_components": threat.affected_components,
        "attack_vector": threat.attack_vector,
        "attacker_profile": threat.attacker_profile,
        "ai_explanation": threat.ai_explanation,
        "mitigation_strategies": threat.mitigation_strategies,
        "threat_id": threat.threat_id,
        "created_at": threat.created_at.isoformat() if threat.created_at else "",
    }
    return ThreatResponse(**threat_dict)


@router.get("/{threat_id}/explain")
async def explain_threat(
    threat_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get explainable AI explanation for a threat."""
    threat = db.query(Threat).filter(Threat.id == threat_id).first()
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat not found"
        )
    
    explanation = ai_engine.explain_threat(threat)
    return explanation


@router.post("/v2x/analyze")
async def analyze_v2x_threats(
    project_id: UUID,
    configuration: Optional[Dict[str, Any]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.TARA_ANALYST.value]))
):
    """Analyze V2X-specific threats for a project using the new production-grade V2X threat module."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.models.vulnerability import Vulnerability
    from app.models.scan import ScanResult
    
    # Get V2X-related vulnerabilities and scan results
    vulnerabilities = db.query(Vulnerability).filter(
        Vulnerability.project_id == project_id
    ).all()
    
    scan_results = []
    for scan in project.scans:
        scan_results.extend(scan.results)
    
    # Use new V2X threat module
    cfg = configuration or {}
    cfg["output_dir"] = cfg.get("output_dir", f"./scan_evidence_v2x/{project_id}")
    v2x_threats_data = v2x_module.identify_threats(vulnerabilities, scan_results, cfg)
    
    # Convert to Threat objects using TARAEngine
    from app.services.threat.tara import TARAEngine
    engine = TARAEngine(output_dir=f"./tara_artifacts/{project_id}")
    threats = []
    
    # Process findings - V2X module returns dicts or Threat objects
    findings = []
    for threat_data in v2x_threats_data:
        if isinstance(threat_data, Threat):
            # Already a Threat object
            threats.append(threat_data)
        elif isinstance(threat_data, dict):
            # Convert dict to findings format
            # Check if it's a V2XThreatFinding dict or legacy format
            if "scenario_id" in threat_data:
                # V2XThreatFinding format
                findings.append({
                    "scenario": {
                        "id": threat_data.get("scenario_id", "UNKNOWN"),
                        "title": threat_data.get("title", ""),
                        "description": threat_data.get("description", ""),
                        "attack_vector": threat_data.get("attack_vector", ""),
                        "attacker_profile": threat_data.get("attacker_profile", ""),
                        "damage_scenario": threat_data.get("damage_scenario", ""),
                        "risk_factors": ["critical"] if threat_data.get("score", {}).get("risk", 0) >= 0.8 else ["high"] if threat_data.get("score", {}).get("risk", 0) >= 0.6 else ["medium"],
                        "iso21434_tags": threat_data.get("iso21434_tags", []),
                    },
                    "related_vulnerabilities": [],
                    "related_scan_results": [],
                    "mitigations": threat_data.get("mitigations", []),
                    "related_evidence": [{"evidence_hash": e.get("evidence_hash", "")} for e in threat_data.get("related_evidence", [])],
                })
            else:
                # Legacy format
                findings.append({
                    "scenario": threat_data.get("scenario", {}),
                    "related_vulnerabilities": threat_data.get("related_vulnerabilities", []),
                    "related_scan_results": threat_data.get("related_scan_results", []),
                    "mitigations": threat_data.get("mitigations", []),
                    "related_evidence": threat_data.get("related_evidence", []),
                })
    
    # Process through TARAEngine
    if findings:
        _, _, _ = engine._process_findings(project, findings, "V2X", threats, [], [])
    
    # Save to database
    for threat in threats:
        db.add(threat)
    db.commit()
    
    # Refresh to get IDs
    for threat in threats:
        db.refresh(threat)
    
    return {
        "module": "V2X",
        "threats_identified": len(threats),
        "threats": threats
    }


@router.post("/ota/analyze")
async def analyze_ota_threats(
    project_id: UUID,
    configuration: Optional[Dict[str, Any]] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.TARA_ANALYST.value]))
):
    """Analyze OTA-specific threats for a project using the new production-grade OTA threat module."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Project not found"
        )
    
    from app.models.vulnerability import Vulnerability
    from app.models.scan import ScanResult
    
    # Get OTA-related vulnerabilities and scan results
    vulnerabilities = db.query(Vulnerability).filter(
        Vulnerability.project_id == project_id
    ).all()
    
    scan_results = []
    for scan in project.scans:
        scan_results.extend(scan.results)
    
    # Use new OTA threat module
    ota_threats_data = ota_module.identify_threats(vulnerabilities, scan_results, configuration)
    
    # Convert to Threat objects using TARAEngine
    from app.services.threat.tara import TARAEngine
    engine = TARAEngine(output_dir=f"./tara_artifacts/{project_id}")
    threats = []
    
    # Process findings - OTA module returns dict format
    findings = []
    for threat_data in ota_threats_data:
        if isinstance(threat_data, dict):
            findings.append({
                "scenario": threat_data.get("scenario", {}),
                "related_vulnerabilities": threat_data.get("related_vulnerabilities", []),
                "related_scan_results": threat_data.get("related_scan_results", []),
                "mitigations": threat_data.get("mitigations", []),
                "related_evidence": threat_data.get("related_evidence", []),
            })
    
    # Process through TARAEngine
    _, _, _ = engine._process_findings(project, findings, "OTA", threats, [], [])
    
    # Save to database
    for threat in threats:
        db.add(threat)
    db.commit()
    
    # Refresh to get IDs
    for threat in threats:
        db.refresh(threat)
    
    return {
        "module": "OTA",
        "threats_identified": len(threats),
        "threats": threats
    }


@router.get("/v2x/scenarios")
async def list_v2x_scenarios(
    current_user: dict = Depends(get_current_user)
):
    """List all V2X threat scenarios."""
    return {
        "module": "V2X",
        "total_scenarios": len(v2x_module.V2X_THREAT_SCENARIOS),
        "scenarios": v2x_module.V2X_THREAT_SCENARIOS
    }


@router.get("/ota/scenarios")
async def list_ota_scenarios(
    current_user: dict = Depends(get_current_user)
):
    """List all OTA threat scenarios."""
    return {
        "module": "OTA",
        "total_scenarios": len(ota_module.OTA_THREAT_SCENARIOS),
        "scenarios": ota_module.OTA_THREAT_SCENARIOS
    }


@router.get("/v2x/{threat_id}/mitigation")
async def get_v2x_mitigation(
    threat_id: str,
    current_user: dict = Depends(get_current_user)
):
    """Get mitigation strategies for a V2X threat."""
    strategies = v2x_module.get_mitigation_strategies(threat_id)
    attack_tree = v2x_module.get_attack_tree(threat_id)
    
    return {
        "threat_id": threat_id,
        "mitigation_strategies": strategies,
        "attack_tree": attack_tree
    }


@router.get("/ota/{threat_id}/mitigation")
async def get_ota_mitigation(
    threat_id: str,
    current_user: dict = Depends(get_current_user)
):
    """Get mitigation strategies for an OTA threat."""
    strategies = ota_module.get_mitigation_strategies(threat_id)
    attack_tree = ota_module.get_attack_tree(threat_id)
    
    return {
        "threat_id": threat_id,
        "mitigation_strategies": strategies,
        "attack_tree": attack_tree
    }


@router.get("/global/latest")
async def get_latest_global_threats(
    limit: int = 10,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    force_refresh: bool = False,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """
    Get latest global threats from external threat intelligence sources.
    
    Args:
        limit: Maximum number of threats to return (default: 10, max: 100)
        severity: Filter by severity (critical, high, medium, low)
        category: Filter by category
        force_refresh: If True, bypass cache and fetch fresh data from APIs
    """
    from app.services.threat_intelligence.global_threats import GlobalThreatIntelligence
    
    # Limit the maximum to prevent abuse
    limit = min(limit, 100)
    
    intelligence = GlobalThreatIntelligence()
    threats = intelligence.get_latest_global_threats(
        limit=limit,
        severity=severity,
        category=category,
        force_refresh=force_refresh
    )
    
    # Determine if we have real data or sample data
    has_real_data = any(
        t.get("source") == "NVD" and 
        t.get("id", "").startswith("CVE-") and 
        len(t.get("id", "")) > 10
        for t in threats
    )
    
    return {
        "threats": threats,
        "total": len(threats),
        "fetched_at": datetime.utcnow().isoformat(),
        "source": "NVD API" if has_real_data else "Sample Data (API unavailable)",
        "is_real_data": has_real_data
    }

