"""Quantum-Ready Crypto Suite API endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from uuid import UUID
from pydantic import BaseModel, model_validator
from datetime import datetime

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.core.config import settings

from app.models.project import Project
from app.models.scan import Scan, ScanType, ScanStatus, ScanResult
from app.models.quantum_crypto import (
    CryptoFinding, CryptoBOM, CryptoRemediation, PQCPolicyMapping,
    PQCPolicy, CryptoContext, QuantumThreatScenario
)
from app.models.user import UserRole

from app.services.scanner.crypto_inventory_scanner import CryptoInventoryScanner
from app.services.quantum.pqc_policy_engine import PQCPolicyEngine
from app.services.quantum.crypto_remediation_engine import CryptoRemediationEngine

router = APIRouter()


# ----------------------------
# Pydantic models
# ----------------------------

class CryptoFindingResponse(BaseModel):
    id: UUID
    project_id: UUID
    file_path: str
    line_number: int
    library: Optional[str]
    algorithm: str
    key_size: Optional[int]
    curve: Optional[str]
    usage: str
    evidence: Optional[str]
    is_quantum_weak: bool
    quantum_threat_scenario: Optional[str]
    risk_level: Optional[str]
    context: Optional[str]
    required_pqc_policy: Optional[str]
    current_policy: Optional[str]
    iso_21434_reference: Optional[str]
    created_at: str

    class Config:
        from_attributes = True

    @model_validator(mode="before")
    @classmethod
    def convert(cls, data):
        if hasattr(data, "__dict__") and not isinstance(data, dict):
            d = {}
            for k, v in data.__dict__.items():
                if k.startswith("_"):
                    continue
                if hasattr(v, "value"):
                    d[k] = v.value
                elif isinstance(v, datetime):
                    d[k] = v.isoformat()
                else:
                    d[k] = v
            return d
        if isinstance(data, dict):
            for k in ["quantum_threat_scenario", "context", "required_pqc_policy", "current_policy"]:
                if k in data and hasattr(data[k], "value"):
                    data[k] = data[k].value
            if "created_at" in data and isinstance(data["created_at"], datetime):
                data["created_at"] = data["created_at"].isoformat()
        return data


class CryptoBOMResponse(BaseModel):
    id: UUID
    project_id: UUID
    bom_version: str
    generated_at: Optional[str]
    scanner_version: Optional[str]
    bom_data: dict
    total_findings: int
    quantum_weak_count: int
    hybrid_ready_count: int
    pqc_ready_count: int
    created_at: str

    class Config:
        from_attributes = True


class PQCPolicyMappingCreate(BaseModel):
    context: str
    policy: str
    requirements: Optional[dict] = None
    effective_date: Optional[str] = None


# ----------------------------
# Helpers
# ----------------------------

def _utcnow() -> datetime:
    return datetime.utcnow()

def _infer_context(raw: Dict[str, Any]) -> CryptoContext:
    usage = (raw.get("usage") or "").lower()
    evidence = (raw.get("evidence") or "").lower()
    file_path = (raw.get("file_path") or "").lower()

    # Heuristics (simple, but far better than a constant)
    if "v2x" in evidence or "dsrc" in evidence or "c-v2x" in evidence or "v2x" in file_path:
        # Determine if it's certificates or messaging based on usage
        if usage in {"signing", "certificate", "cert"} or "cert" in evidence:
            return CryptoContext.V2X_CERTIFICATES
        else:
            return CryptoContext.V2X_MESSAGING
    if "ota" in evidence or "firmware" in evidence or "boot" in evidence or "update" in evidence:
        return CryptoContext.OTA_SIGNING
    if usage in {"code_signing", "firmware_signing"}:
        return CryptoContext.OTA_SIGNING
    if usage in {"key_exchange", "tls", "handshake"} or "tls" in evidence:
        # Check if it's vehicle-cloud TLS or general TLS
        if "vehicle" in evidence or "cloud" in evidence:
            return CryptoContext.VEHICLE_CLOUD_TLS
        return CryptoContext.TLS_SESSIONS
    if "provision" in evidence or "certificate" in evidence:
        return CryptoContext.PROVISIONING
    if "identity" in evidence or usage == "identity":
        return CryptoContext.VEHICLE_IDENTITY
    if "firmware" in evidence and "encrypt" in evidence:
        return CryptoContext.FIRMWARE_ENCRYPTION
    return CryptoContext.TLS_SESSIONS


# ----------------------------
# Endpoints
# ----------------------------

@router.post("/scan/{project_id}", response_model=dict)
async def run_crypto_inventory_scan(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """Run cryptographic inventory scan on a project (idempotent + audit-friendly)."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    # Prevent parallel CRYPTO_INVENTORY scans for the same project
    active = db.query(Scan).filter(
        Scan.project_id == project_id,
        Scan.scan_type == ScanType.CRYPTO_INVENTORY,
        Scan.status == ScanStatus.RUNNING
    ).first()
    if active:
        raise HTTPException(status_code=409, detail=f"Crypto inventory scan already running: {active.id}")

    scan = Scan(
        project_id=project_id,
        scan_type=ScanType.CRYPTO_INVENTORY,
        status=ScanStatus.RUNNING,
        started_at=_utcnow(),
        configuration={"source_path": getattr(project, "source_path", None)}
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    try:
        scanner = CryptoInventoryScanner()

        # Prefer consistent scanner signature: scan(project, config)
        scan_config = scan.configuration or {}
        if not scan_config.get("source_path"):
            scan_config["source_path"] = getattr(project, "source_path", None)

        # Optional sandbox enforcement similar to scan.py
        sp = scan_config.get("source_path")
        scan_work_dir = getattr(settings, "SCAN_WORK_DIR", None)
        if sp and scan_work_dir and scan_work_dir.strip():
            work_dir = os.path.abspath(os.path.expanduser(scan_work_dir))
            if not os.path.abspath(sp).startswith(work_dir):
                raise ValueError(
                    f"Scan path outside allowed workspace. "
                    f"Path: '{sp}', Allowed workspace: '{work_dir}'. "
                    f"To disable workspace restriction, set SCAN_WORK_DIR to empty in .env file."
                )

        scan_results = scanner.scan(project, scan_config)

        # Persist scan results into ScanResult table (consistent)
        persisted = []
        for r in scan_results:
            sr = ScanResult(
                scan_id=scan.id,
                rule_id=r.rule_id,
                rule_name=r.rule_name,
                severity=r.severity,
                file_path=r.file_path,
                line_number=r.line_number,
                message=r.message,
                raw_data=r.raw_data,
                scan_metadata=r.scan_metadata
            )
            db.add(sr)
            persisted.append(sr)

        # Build BOM data
        bom_data = scanner.generate_crypto_bom_from_results(scan_results, getattr(project, "name", "project"))

        crypto_bom = CryptoBOM(
            project_id=project_id,
            scan_id=scan.id,
            bom_version="1.0",
            generated_at=_utcnow(),
            scanner_version=getattr(scanner, "version", getattr(scanner, "scanner_version", "unknown")),
            bom_data=bom_data,
            total_findings=len(scan_results),
            quantum_weak_count=sum(1 for r in scan_results if (r.raw_data or {}).get("is_quantum_weak")),
            hybrid_ready_count=bom_data.get("summary", {}).get("hybrid_ready_count", 0),
            pqc_ready_count=bom_data.get("summary", {}).get("pqc_ready_count", 0),
        )
        db.add(crypto_bom)

        # Create CryptoFinding records (policy mapped)
        policy_engine = PQCPolicyEngine(db)

        for r in scan_results:
            raw = r.raw_data or {}
            ctx = _infer_context({**raw, "file_path": r.file_path})

            finding = CryptoFinding(
                project_id=project_id,
                scan_id=scan.id,
                file_path=r.file_path or "",
                line_number=int(r.line_number) if r.line_number else 0,
                library=raw.get("library"),
                algorithm=raw.get("algorithm", "") or "",
                key_size=raw.get("key_size"),
                curve=raw.get("curve"),
                usage=(raw.get("usage", "") or ""),
                evidence=raw.get("evidence"),
                is_quantum_weak=bool(raw.get("is_quantum_weak", False)),
                context=ctx,
                current_policy=PQCPolicy.CLASSIC,
                created_at=_utcnow()
            )

            finding.required_pqc_policy = policy_engine.get_policy_for_context(ctx, str(project_id))
            # Prefer public method if available
            if hasattr(policy_engine, "map_to_iso_21434"):
                finding.iso_21434_reference = policy_engine.map_to_iso_21434(finding, ctx)
            else:
                finding.iso_21434_reference = policy_engine._map_to_iso_21434(finding, ctx)  # fallback

            if finding.is_quantum_weak:
                finding.risk_level = "critical" if finding.usage.lower() == "key_exchange" else "high"
                finding.quantum_threat_scenario = QuantumThreatScenario.STORE_NOW_DECRYPT_LATER

            db.add(finding)

        scan.status = ScanStatus.COMPLETED
        scan.completed_at = _utcnow()

        if not scan_results:
            scan.error_message = (
                "Crypto inventory scan completed with zero findings. "
                "Verify source_path, repo contents, and scanner rules."
            )

        db.commit()
        db.refresh(crypto_bom)

        return {
            "scan_id": str(scan.id),
            "status": "completed",
            "findings_count": len(scan_results),
            "quantum_weak_count": crypto_bom.quantum_weak_count,
            "bom_id": str(crypto_bom.id),
        }

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.error_message = str(e)
        scan.completed_at = _utcnow()
        db.commit()
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


@router.get("/findings/{project_id}", response_model=List[CryptoFindingResponse])
async def list_crypto_findings(
    project_id: UUID,
    quantum_weak_only: bool = Query(False),
    scan_id: Optional[UUID] = Query(None, description="Optional scan_id filter"),
    skip: int = 0,
    limit: int = 200,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    q = db.query(CryptoFinding).filter(CryptoFinding.project_id == project_id)
    if scan_id:
        q = q.filter(CryptoFinding.scan_id == scan_id)
    if quantum_weak_only:
        q = q.filter(CryptoFinding.is_quantum_weak.is_(True))

    findings = q.offset(skip).limit(limit).all()
    return [CryptoFindingResponse.model_validate(f) for f in findings]


@router.get("/bom/{project_id}", response_model=Optional[CryptoBOMResponse])
async def get_crypto_bom(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    bom = db.query(CryptoBOM).filter(
        CryptoBOM.project_id == project_id
    ).order_by(CryptoBOM.created_at.desc()).first()

    if not bom:
        return None
    return CryptoBOMResponse.model_validate(bom)


@router.get("/compliance-evidence/{project_id}", response_model=dict)
async def get_compliance_evidence(
    project_id: UUID,
    scan_id: Optional[UUID] = Query(None),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    q = db.query(CryptoFinding).filter(CryptoFinding.project_id == project_id)
    if scan_id:
        q = q.filter(CryptoFinding.scan_id == scan_id)
    findings = q.all()

    if not findings:
        # Return empty compliance evidence structure instead of 404
        return {
            "project_id": str(project_id),
            "generated_at": datetime.utcnow().isoformat(),
            "crypto_inventory": {
                "total_findings": 0,
                "quantum_weak": 0,
                "by_context": {},
                "by_policy": {}
            },
            "migration_plan": {
                "status": "not_started",
                "findings_requiring_migration": []
            },
            "residual_risk": {
                "level": "none",
                "description": "No crypto findings to assess"
            },
            "iso_21434_references": []
        }

    policy_engine = PQCPolicyEngine(db)
    return policy_engine.create_compliance_evidence(str(project_id), findings)


@router.post("/remediation/{finding_id}", response_model=dict)
async def generate_remediation(
    finding_id: UUID,
    remediation_type: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    finding = db.query(CryptoFinding).filter(CryptoFinding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Crypto finding not found")

    remediation_engine = CryptoRemediationEngine(db)
    remediation = remediation_engine.generate_remediation(finding, remediation_type)

    db.add(remediation)
    db.commit()
    db.refresh(remediation)

    return {
        "remediation_id": str(remediation.id),
        "description": remediation.description,
        "suggested_algorithm": remediation.suggested_algorithm,
        "suggested_hybrid_approach": remediation.suggested_hybrid_approach,
        "code_diff": remediation.code_diff,
        "unit_tests": remediation.unit_tests,
        "rollback_strategy": remediation.rollback_strategy,
    }


@router.post("/policy-mapping/{project_id}", response_model=dict)
async def create_policy_mapping(
    project_id: UUID,
    mapping: PQCPolicyMappingCreate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    existing = db.query(PQCPolicyMapping).filter(
        PQCPolicyMapping.project_id == project_id,
        PQCPolicyMapping.context == CryptoContext(mapping.context),
        PQCPolicyMapping.is_active.is_(True)
    ).first()

    if existing:
        existing.policy = PQCPolicy(mapping.policy)
        existing.requirements = mapping.requirements
        existing.effective_date = mapping.effective_date
        db.commit()
        db.refresh(existing)
        return {"mapping_id": str(existing.id), "status": "updated"}

    new_mapping = PQCPolicyMapping(
        project_id=project_id,
        context=CryptoContext(mapping.context),
        policy=PQCPolicy(mapping.policy),
        requirements=mapping.requirements,
        effective_date=mapping.effective_date,
        is_active=True,
    )
    db.add(new_mapping)
    db.commit()
    db.refresh(new_mapping)
    return {"mapping_id": str(new_mapping.id), "status": "created"}
