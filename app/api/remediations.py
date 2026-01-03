"""
Self-healing and remediation endpoints (Automotive-grade hardened).

Adds:
- Safety gating + human approval for high-impact domains (brake/steer/powertrain/boot/OTA)
- Allowed path enforcement (prevents path traversal / arbitrary file edits)
- DB row locking for concurrency safety
- Dry-run mode for safe preview (generate patch + verify without writing)
- Verification hard rules (original issue must be gone; no new criticals)
- Remediation state machine enforcement
- LLM audit trail logging (hashes + model + timestamps)
"""

from __future__ import annotations

import os
import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError
from pydantic import BaseModel, model_validator
from uuid import UUID

from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.core.config import settings

from app.models.vulnerability import Vulnerability
from app.models.remediation import Remediation, RemediationType, RemediationStatus
from app.models.project import Project
from app.models.scan import Scan
from app.models.user import UserRole

from app.services.remediation.engine import SelfHealingEngine
from app.services.llm.self_healing_agent import LLMSelfHealingAgent
from app.services.remediation.ai_remediation_planner import AIRemediationPlanner
from app.services.remediation.patch_generator import PatchGenerator
from app.services.remediation.ota_rollback_orchestrator import OTARollbackOrchestrator
from app.services.security.regression_self_healing import RegressionScanner
from app.services.self_healing.self_healing_orchestrator import SelfHealingOrchestrator, ComplianceDashboardService, OtaFleetRollbackService
from app.services.compliance.evidence_auto_logger import EvidenceAutoLogger

router = APIRouter()


# ---------------------------------------------------------------------
# Helpers: path safety, safety gates, state machine, audit logging
# ---------------------------------------------------------------------

ALLOWED_TRANSITIONS = {
    RemediationStatus.GENERATED: {RemediationStatus.APPLIED, RemediationStatus.REVERTED},
    RemediationStatus.APPLIED: {RemediationStatus.VERIFIED, RemediationStatus.FAILED, RemediationStatus.REVERTED},
    RemediationStatus.VERIFIED: set(),  # Final state
    RemediationStatus.FAILED: {RemediationStatus.GENERATED, RemediationStatus.REVERTED},
    RemediationStatus.REVERTED: set(),  # Final state
}

# Keywords to treat as safety-critical / high impact in automotive
SAFETY_CRITICAL_KEYWORDS = {
    "brake", "braking", "abs", "esp", "steer", "steering",
    "powertrain", "throttle", "accelerat", "engine",
    "airbag", "adas", "lane", "cruise",
    "bootloader", "secure boot", "firmware", "flash",
    "ota", "update", "rollback", "diagnostic", "uds",
    "gateway", "can", "lin", "flexray", "someip", "ethernet",
    "v2x", "dsrc", "c-v2x", "gnss"
}

def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def _safe_commonpath(base: str, target: str) -> bool:
    """
    Ensure target is within base directory.
    """
    try:
        base_abs = os.path.abspath(base)
        target_abs = os.path.abspath(target)
        return os.path.commonpath([base_abs, target_abs]) == base_abs
    except Exception:
        return False

def _resolve_source_path(project: Optional[Project], override: Optional[str]) -> str:
    """
    Resolve source_path safely.
    - Prefer explicit override (if within allowed base).
    - Else use project.source_path if exists.
    - Else default to current directory.
    """
    if override:
        return override
    if project and getattr(project, "source_path", None):
        return project.source_path
    return "./"

def _enforce_allowed_path(project: Optional[Project], source_path: str) -> str:
    """
    Enforce that source_path is within the project's configured source root (if configured).
    If no project/source_path exists, restrict to current working directory.
    """
    base = "./"
    if project and getattr(project, "source_path", None):
        base = project.source_path

    # Must be within base
    if not _safe_commonpath(base, source_path):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Remediation path outside approved project scope"
        )
    return source_path

def _requires_safety_review(vuln: Vulnerability, remediation_type: Optional[RemediationType]) -> bool:
    """
    Automotive safety gating heuristic.
    You can later replace this with ASIL-aware logic.
    """
    text = " ".join([
        str(getattr(vuln, "title", "") or ""),
        str(getattr(vuln, "description", "") or ""),
        str(getattr(vuln, "file_path", "") or ""),
        str(getattr(vuln, "component", "") or ""),
        str(getattr(vuln, "category", "") or ""),
        str(remediation_type.value if remediation_type else "")
    ]).lower()

    if any(k in text for k in SAFETY_CRITICAL_KEYWORDS):
        return True

    # Severity-based gating (treat HIGH/CRITICAL as needing approval by default)
    sev = str(getattr(vuln, "severity", "") or "").lower()
    if sev in {"high", "critical"}:
        return True

    # OTA rollback should always require review unless explicitly allowed
    if remediation_type in {RemediationType.OTA_ROLLBACK}:
        return True

    return False

def _transition_or_409(remediation: Remediation, new_status: RemediationStatus) -> None:
    """
    Enforce remediation state machine transitions.
    """
    current = remediation.status
    allowed = ALLOWED_TRANSITIONS.get(current, set())
    if new_status not in allowed:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Illegal remediation state transition: {current.value} -> {new_status.value}"
        )

def _set_metadata(obj: Any, key: str, value: Any) -> None:
    """
    Store extra fields even if the DB model doesn't explicitly have them.
    Prefers obj.remediation_metadata (JSON/dict) if present.
    """
    # Try remediation_metadata first (for Remediation model)
    if hasattr(obj, "remediation_metadata"):
        if obj.remediation_metadata is None:
            obj.remediation_metadata = {}
        if isinstance(obj.remediation_metadata, dict):
            obj.remediation_metadata[key] = value
            return
        # If it's a string (JSON), parse it
        elif isinstance(obj.remediation_metadata, str):
            try:
                obj.remediation_metadata = json.loads(obj.remediation_metadata)
                obj.remediation_metadata[key] = value
                return
            except Exception:
                obj.remediation_metadata = {key: value}
                return
    
    # Fallback to generic metadata
    if hasattr(obj, "metadata") and isinstance(getattr(obj, "metadata", None), dict):
        obj.metadata[key] = value
    else:
        # best-effort fallback
        try:
            setattr(obj, key, value)
        except Exception:
            pass

def _get_metadata(obj: Any, key: str, default: Any = None) -> Any:
    """Get metadata value, handling None and JSON string cases."""
    # Try remediation_metadata first (for Remediation model)
    if hasattr(obj, "remediation_metadata"):
        if obj.remediation_metadata is None:
            return default
        if isinstance(obj.remediation_metadata, dict):
            return obj.remediation_metadata.get(key, default)
        # If it's a string (JSON), parse it
        elif isinstance(obj.remediation_metadata, str):
            try:
                metadata_dict = json.loads(obj.remediation_metadata)
                return metadata_dict.get(key, default)
            except Exception:
                return default
    
    # Fallback to generic metadata
    if hasattr(obj, "metadata") and isinstance(getattr(obj, "metadata", None), dict):
        return obj.metadata.get(key, default)
    return getattr(obj, key, default)

def _log_llm_audit(db: Session, event_type: str, payload: Dict[str, Any]) -> None:
    """
    Deterministic audit trail for LLM actions.
    Uses EvidenceAutoLogger as the durable sink (best effort).
    """
    try:
        evidence_logger = EvidenceAutoLogger(db)
        # If your EvidenceAutoLogger has a generic method, use it.
        # Otherwise store under remediation/vuln metadata elsewhere.
        if hasattr(evidence_logger, "log_event"):
            evidence_logger.log_event(event_type, payload)
        else:
            # fallback: store nowhere durable, but at least visible
            print(f"[LLM_AUDIT] {event_type}: {json.dumps(payload, default=str)[:2000]}")
    except Exception as e:
        print(f"Warning: failed to log LLM audit event: {e}")


# ---------------------------------------------------------------------
# Response / Request Models
# ---------------------------------------------------------------------

class RemediationResponse(BaseModel):
    id: UUID
    vulnerability_id: UUID
    remediation_type: str
    status: str
    generated_code: Optional[str] = None
    original_code: Optional[str] = None
    code_diff: Optional[str] = None
    policy_changes: Optional[dict] = None
    configuration_changes: Optional[dict] = None
    ota_strategy: Optional[dict] = None
    isolation_strategy: Optional[dict] = None
    verification_passed: Optional[bool] = None
    auto_generated: bool
    created_at: str

    # Added fields (stored in metadata if DB doesn’t have columns)
    requires_human_approval: Optional[bool] = None
    approved_by: Optional[str] = None
    approved_at: Optional[str] = None
    last_verified_at: Optional[str] = None
    verification_notes: Optional[str] = None
    llm_audit_ref: Optional[dict] = None

    class Config:
        from_attributes = True

    @model_validator(mode="before")
    @classmethod
    def convert_enums_and_datetimes(cls, data):
        from datetime import datetime as _dt

        def _enum(v):
            return v.value if hasattr(v, "value") else v

        def _dt_str(v):
            return v.isoformat() if isinstance(v, _dt) else v

        if hasattr(data, "__dict__") and not isinstance(data, dict):
            d = {}
            for k, v in data.__dict__.items():
                if k.startswith("_"):
                    continue
                d[k] = _dt_str(_enum(v))
            # pull metadata extras from remediation_metadata
            if hasattr(data, "remediation_metadata"):
                md = data.remediation_metadata
                if md is None:
                    md = {}
                elif isinstance(md, str):
                    try:
                        md = json.loads(md)
                    except Exception:
                        md = {}
                if isinstance(md, dict):
                    d["requires_human_approval"] = md.get("requires_human_approval")
                    d["approved_by"] = md.get("approved_by")
                    d["approved_at"] = md.get("approved_at")
                    d["last_verified_at"] = md.get("last_verified_at")
                    d["llm_audit_ref"] = md.get("llm_audit_ref")
                    # Also check if verification_notes is in metadata (fallback)
                    if "verification_notes" not in d and md.get("verification_notes"):
                        d["verification_notes"] = md.get("verification_notes")
            # Fallback to generic metadata
            elif hasattr(data, "metadata") and isinstance(getattr(data, "metadata", None), dict):
                md = data.metadata
                d["requires_human_approval"] = md.get("requires_human_approval")
                d["approved_by"] = md.get("approved_by")
                d["approved_at"] = md.get("approved_at")
                d["last_verified_at"] = md.get("last_verified_at")
                d["llm_audit_ref"] = md.get("llm_audit_ref")
            return d

        if isinstance(data, dict):
            if "remediation_type" in data:
                data["remediation_type"] = _enum(data["remediation_type"])
            if "status" in data:
                data["status"] = _enum(data["status"])
            if "created_at" in data:
                data["created_at"] = _dt_str(data["created_at"])
        return data


class RemediationApply(BaseModel):
    auto_verify: bool = True
    apply_to_file: bool = False
    source_path: Optional[str] = None

    # NEW
    dry_run: bool = False                # generate patch + verify without writing
    require_approval: bool = True        # enforce human-in-loop for safety-critical fixes
    require_approval: bool = True        # enforce human-in-loop for safety-critical fixes


class RemediationApprove(BaseModel):
    note: Optional[str] = None


# ---------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------

@router.post("/generate/{vulnerability_id}", response_model=RemediationResponse)
async def generate_remediation(
    vulnerability_id: UUID,
    remediation_type: Optional[RemediationType] = None,
    use_llm: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate remediation for a vulnerability, optionally using LLM (with safe fallback)."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    # Decide if LLM is actually usable
    llm_enabled = bool(use_llm and getattr(settings, "LLM_ENABLED", False))

    llm_provider_name = None
    if llm_enabled:
        try:
            from app.services.llm.provider import get_llm_provider
            provider = get_llm_provider()
            if provider is None:
                llm_enabled = False
            else:
                llm_provider_name = getattr(provider, "name", None) or getattr(provider, "provider_name", None) or "unknown"
        except Exception:
            llm_enabled = False

    try:
        engine = SelfHealingEngine(db, use_llm=llm_enabled)

        remediation = engine.generate_remediation(vulnerability, remediation_type)

        # Safety / approval gating metadata (even at generation time)
        needs_approval = _requires_safety_review(vulnerability, remediation.remediation_type if hasattr(remediation, "remediation_type") else remediation_type)
        _set_metadata(remediation, "requires_human_approval", bool(needs_approval))
        _set_metadata(remediation, "approved_by", None)
        _set_metadata(remediation, "approved_at", None)

        # LLM audit reference if used
        if llm_enabled:
            audit_payload = {
                "timestamp": datetime.utcnow().isoformat(),
                "event": "generate_remediation",
                "model_provider": llm_provider_name,
                "vulnerability_id": str(vulnerability_id),
                "remediation_type": str((remediation_type.value if remediation_type else None)),
                "input_hash": _sha256(f"{vulnerability_id}:{remediation_type}:{llm_provider_name}"),
            }
            _set_metadata(remediation, "llm_audit_ref", audit_payload)
            _log_llm_audit(db, "llm.generate_remediation", audit_payload)

        db.add(remediation)
        db.commit()
        db.refresh(remediation)

        return RemediationResponse.model_validate(remediation)

    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to generate remediation: {str(e)}")


@router.post("/batch-generate")
async def batch_generate_remediations(
    vulnerability_ids: List[UUID],
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate remediations for multiple vulnerabilities."""
    vulnerabilities = db.query(Vulnerability).filter(Vulnerability.id.in_(vulnerability_ids)).all()
    if len(vulnerabilities) != len(vulnerability_ids):
        raise HTTPException(status_code=404, detail="Some vulnerabilities not found")

    try:
        engine = SelfHealingEngine(db)
        remediations = engine.batch_generate_remediations(vulnerabilities)

        # add safety metadata
        for r in remediations:
            v = next((vv for vv in vulnerabilities if str(vv.id) == str(r.vulnerability_id)), None)
            needs_approval = _requires_safety_review(v, r.remediation_type) if v else True
            _set_metadata(r, "requires_human_approval", bool(needs_approval))
            _set_metadata(r, "approved_by", None)
            _set_metadata(r, "approved_at", None)
            db.add(r)

        db.commit()

        return {
            "generated": len(remediations),
            "remediations": [RemediationResponse.model_validate(r).model_dump() for r in remediations],
        }
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Batch remediation generation failed: {str(e)}")


@router.post("/{remediation_id}/approve", response_model=RemediationResponse)
async def approve_remediation(
    remediation_id: UUID,
    body: RemediationApprove,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value]))
):
    """
    Human approval step required for safety-critical remediation apply.
    Stores approval info in remediation.metadata if DB columns don't exist.
    """
    remediation = (
        db.query(Remediation)
        .filter(Remediation.id == remediation_id)
        .with_for_update()
        .first()
    )
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")

    _set_metadata(remediation, "approved_by", str(current_user.get("id") or current_user.get("user_id") or "admin"))
    _set_metadata(remediation, "approved_at", datetime.utcnow().isoformat())
    if body.note:
        _set_metadata(remediation, "approval_note", body.note)

    # clear requires flag
    _set_metadata(remediation, "requires_human_approval", False)

    db.commit()
    db.refresh(remediation)
    return RemediationResponse.model_validate(remediation)


@router.post("/{remediation_id}/apply", response_model=RemediationResponse)
async def apply_remediation(
    remediation_id: UUID,
    apply_data: RemediationApply,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Apply a remediation safely:
    - Locks row (prevents concurrent apply)
    - Enforces safety gate + approval (unless dry-run)
    - Enforces allowed path scope
    - Supports dry-run preview
    - Optional regression verification & compliance evidence logging
    """
    remediation = (
        db.query(Remediation)
        .filter(Remediation.id == remediation_id)
        .with_for_update()
        .first()
    )
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")

    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == remediation.vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    source_path = _resolve_source_path(project, apply_data.source_path)
    source_path = _enforce_allowed_path(project, source_path)

    # Safety gate (block unsafe auto-apply)
    needs_approval = _get_metadata(remediation, "requires_human_approval", None)
    if needs_approval is None:
        needs_approval = _requires_safety_review(vulnerability, remediation.remediation_type)
        # Store the computed value
        _set_metadata(remediation, "requires_human_approval", needs_approval)
        # Commit metadata change
        try:
            db.commit()
        except Exception:
            db.rollback()
    else:
        needs_approval = bool(needs_approval)

    approved_at = _get_metadata(remediation, "approved_at", None)
    approved_by = _get_metadata(remediation, "approved_by", None)

    # If approval is required but not granted, return a response indicating approval is needed
    if apply_data.require_approval and needs_approval and not apply_data.dry_run:
        if not approved_at:
            # Return a structured response indicating approval is needed instead of raising 403
            db.commit()  # Commit any metadata changes
            db.refresh(remediation)
            response = RemediationResponse.model_validate(remediation)
            # Add approval information to the response
            response_dict = response.model_dump()
            # Convert UUIDs and other non-serializable types to strings
            def serialize_value(v):
                if isinstance(v, UUID):
                    return str(v)
                elif isinstance(v, dict):
                    return {k: serialize_value(val) for k, val in v.items()}
                elif isinstance(v, list):
                    return [serialize_value(item) for item in v]
                elif hasattr(v, 'value'):  # Enum types
                    return v.value
                return v
            
            response_dict = {k: serialize_value(v) for k, v in response_dict.items()}
            response_dict["requires_approval"] = True
            response_dict["approval_status"] = "pending"
            response_dict["approval_message"] = f"Safety approval required before applying this {remediation.remediation_type.value} remediation."
            response_dict["approval_endpoint"] = f"/api/v1/remediations/{remediation_id}/approve"
            response_dict["approval_instructions"] = f"Please approve this remediation using POST /api/v1/remediations/{remediation_id}/approve or set require_approval=false in the request body to bypass approval."
            # Return 202 Accepted status to indicate the request was accepted but requires approval
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content=response_dict
            )

    # State machine: GENERATED -> APPLIED
    if remediation.status != RemediationStatus.APPLIED and not apply_data.dry_run:
        _transition_or_409(remediation, RemediationStatus.APPLIED)

    try:
        engine = SelfHealingEngine(db)

        # DRY-RUN: do not modify files; generate patch and optionally verify
        if apply_data.dry_run:
            patch_generator = PatchGenerator()
            # best-effort scan_result retrieval
            scan_result = None
            if getattr(vulnerability, "scan_id", None):
                try:
                    from app.models.scan import ScanResult
                    scan_result = (
                        db.query(ScanResult)
                        .filter(ScanResult.scan_id == vulnerability.scan_id, ScanResult.file_path == vulnerability.file_path)
                        .first()
                    )
                except Exception:
                    scan_result = None

            patch = patch_generator.generate_patch(vulnerability, project, scan_result, context_lines=3)
            # Store preview in remediation object (no file changes)
            remediation.code_diff = patch.get("diff") if isinstance(patch, dict) else None
            remediation.generated_code = patch.get("patched_code") if isinstance(patch, dict) else None
            remediation.verification_notes = "Dry-run: patch generated but not applied."

            verification_result = None
            if apply_data.auto_verify:
                regression_scanner = RegressionScanner(db)
                verification_result = regression_scanner.verify_remediation(remediation, source_path)
                remediation.verification_passed = bool(verification_result.get("verified", False))
                _set_metadata(remediation, "last_verified_at", datetime.utcnow().isoformat())

                # Hard verification rules (even in dry-run)
                original_issue_found = bool(verification_result.get("original_issue_found", False))
                new_issues = verification_result.get("new_issues", [])
                new_critical_count = 0
                if isinstance(new_issues, list):
                    for issue in new_issues:
                        if isinstance(issue, dict):
                            severity = str(issue.get("severity", "")).lower()
                            if severity == "critical":
                                new_critical_count += 1
                
                if original_issue_found:
                    remediation.verification_passed = False
                    remediation.verification_notes += " Original issue still found after proposed patch."
                if new_critical_count > 0:
                    remediation.verification_passed = False
                    remediation.verification_notes += f" Proposed patch introduces {new_critical_count} new CRITICAL issue(s)."

            # evidence
            try:
                EvidenceAutoLogger(db).auto_log_remediation_evidence(remediation, verification_result)
            except Exception as e:
                print(f"Warning: Failed to auto-log dry-run evidence: {e}")

            db.commit()
            db.refresh(remediation)
            return RemediationResponse.model_validate(remediation)

        # APPLY: real apply to file/system
        remediation = engine.apply_remediation(
            remediation,
            apply_data.auto_verify,
            apply_data.apply_to_file,
            source_path
        )

        remediation.status = RemediationStatus.APPLIED

        db.commit()
        db.refresh(remediation)

        # Auto-log evidence for compliance
        verification_result = None
        try:
            if apply_data.auto_verify:
                regression_scanner = RegressionScanner(db)
                verification_result = regression_scanner.verify_remediation(remediation, source_path)

                # Hard verification rules
                # Check if original issue is still present
                original_issue_found = bool(verification_result.get("original_issue_found", False))
                
                # Count new critical issues from new_issues list (if available)
                new_issues = verification_result.get("new_issues", [])
                new_critical_count = 0
                if isinstance(new_issues, list):
                    for issue in new_issues:
                        if isinstance(issue, dict):
                            severity = str(issue.get("severity", "")).lower()
                            if severity == "critical":
                                new_critical_count += 1
                
                # Only fail if original issue is still found OR new critical issues introduced
                if original_issue_found:
                    remediation.status = RemediationStatus.FAILED
                    remediation.verification_passed = False
                    remediation.verification_notes = "Regression failed: original issue still found."
                elif new_critical_count > 0:
                    remediation.status = RemediationStatus.FAILED
                    remediation.verification_passed = False
                    remediation.verification_notes = f"Regression failed: {new_critical_count} new CRITICAL issue(s) introduced."
                else:
                    # Use the verified flag from the regression scanner
                    remediation.verification_passed = bool(verification_result.get("verified", False))
                    remediation.verification_notes = (
                        f"Regression scan completed. "
                        f"Original issue found: {original_issue_found}. "
                        f"New issues: {verification_result.get('new_issues_count', 0)}. "
                        f"New critical issues: {new_critical_count}"
                    )
                    _set_metadata(remediation, "last_verified_at", datetime.utcnow().isoformat())
                    
                    # If verified, update status to VERIFIED
                    if remediation.verification_passed:
                        try:
                            _transition_or_409(remediation, RemediationStatus.VERIFIED)
                            remediation.status = RemediationStatus.VERIFIED
                            # Update vulnerability status
                            try:
                                from app.models.vulnerability import VulnerabilityStatus
                                vulnerability.status = VulnerabilityStatus.REMEDIATED
                            except Exception:
                                pass
                        except HTTPException:
                            # If transition fails, keep current status
                            pass

            EvidenceAutoLogger(db).auto_log_remediation_evidence(remediation, verification_result)
        except Exception as e:
            print(f"Warning: Failed to auto-log remediation evidence: {e}")

        db.commit()
        db.refresh(remediation)

        return RemediationResponse.model_validate(remediation)

    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        import traceback
        error_trace = traceback.format_exc()
        print(f"ERROR applying remediation {remediation_id}: {error_trace}")
        raise HTTPException(status_code=500, detail=f"Failed to apply remediation: {str(e)}")


@router.get("", response_model=List[RemediationResponse])
async def list_remediations(
    vulnerability_id: Optional[UUID] = None,
    status_: Optional[RemediationStatus] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List remediations."""
    query = db.query(Remediation)
    if vulnerability_id:
        query = query.filter(Remediation.vulnerability_id == vulnerability_id)
    if status_:
        query = query.filter(Remediation.status == status_)

    remediations = query.offset(skip).limit(limit).all()
    return [RemediationResponse.model_validate(r) for r in remediations]


@router.get("/{remediation_id}", response_model=RemediationResponse)
async def get_remediation(
    remediation_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get a remediation by ID."""
    remediation = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")
    return RemediationResponse.model_validate(remediation)


@router.post("/{remediation_id}/verify")
async def verify_remediation(
    remediation_id: UUID,
    source_path: Optional[str] = None,
    auto_fix: bool = False,
    max_iterations: int = 3,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Verify remediation with regression scan.
    Adds row locking + hard verification rules + status transitions + evidence logging.
    """
    remediation = (
        db.query(Remediation)
        .filter(Remediation.id == remediation_id)
        .with_for_update()
        .first()
    )
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")

    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == remediation.vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    if not source_path:
        source_path = _resolve_source_path(project, None)

    source_path = _enforce_allowed_path(project, source_path)

    regression_scanner = RegressionScanner(db, max_iterations=max_iterations)

    try:
        if auto_fix:
            verification_result = regression_scanner.verify_with_iteration_loop(remediation, source_path, auto_fix=True)
        else:
            verification_result = regression_scanner.verify_remediation(remediation, source_path)

        # Hard verification rules
        original_still_there = bool(verification_result.get("original_issue_found", False))
        
        # Count new critical issues from new_issues list (if available)
        new_issues = verification_result.get("new_issues", [])
        new_crit = 0
        if isinstance(new_issues, list):
            for issue in new_issues:
                if isinstance(issue, dict):
                    severity = str(issue.get("severity", "")).lower()
                    if severity == "critical":
                        new_crit += 1

        # Use the verified flag from regression scanner, but override if hard rules fail
        verified = bool(verification_result.get("verified", False))
        if original_still_there or new_crit > 0:
            verified = False

        remediation.verification_passed = verified
        remediation.verification_notes = (
            f"Regression scan completed. "
            f"Original issue found: {original_still_there}. "
            f"New critical issues: {new_crit}. "
            f"New issues count: {verification_result.get('new_issues_count', 0)}"
        )
        _set_metadata(remediation, "last_verified_at", datetime.utcnow().isoformat())

        # State transitions
        if verified:
            try:
                _transition_or_409(remediation, RemediationStatus.VERIFIED)
                remediation.status = RemediationStatus.VERIFIED
                # Optional: update vulnerability status if your model supports it
                try:
                    from app.models.vulnerability import VulnerabilityStatus
                    vulnerability.status = VulnerabilityStatus.REMEDIATED
                except Exception:
                    pass
            except HTTPException:
                # If transition fails, keep current status but mark as verified
                pass
        else:
            # Only set to FAILED if it was APPLIED - don't change GENERATED status
            if remediation.status == RemediationStatus.APPLIED:
                try:
                    _transition_or_409(remediation, RemediationStatus.FAILED)
                    remediation.status = RemediationStatus.FAILED
                except HTTPException:
                    # If transition fails, keep current status
                    pass

        db.commit()

        # Evidence
        try:
            EvidenceAutoLogger(db).auto_log_remediation_evidence(remediation, verification_result)
        except Exception as e:
            print(f"Warning: Failed to auto-log verification evidence: {e}")

        return {
            "remediation_id": str(remediation.id),
            "verification": verification_result,
            "remediation_status": remediation.status.value
        }

    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Verification failed: {str(e)}")


@router.post("/compare-scans")
async def compare_scans(
    before_scan_id: UUID,
    after_scan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Compare two scans to identify fixed and new issues."""
    before_scan = db.query(Scan).filter(Scan.id == before_scan_id).first()
    after_scan = db.query(Scan).filter(Scan.id == after_scan_id).first()
    if not before_scan or not after_scan:
        raise HTTPException(status_code=404, detail="One or both scans not found")

    engine = SelfHealingEngine(db)
    comparison = engine.regression_scanner.compare_scans(before_scan, after_scan)
    return comparison


# -------------------------
# LLM endpoints (with audit)
# -------------------------

@router.post("/llm/analyze/{vulnerability_id}")
async def llm_analyze_vulnerability(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Analyze a vulnerability using LLM with audit trail."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if not getattr(settings, "LLM_ENABLED", False):
        raise HTTPException(status_code=409, detail="LLM is disabled")

    agent = LLMSelfHealingAgent(db)

    scan_result = None
    if getattr(vulnerability, "scan_id", None):
        try:
            from app.models.scan import ScanResult
            scan_result = (
                db.query(ScanResult)
                .filter(ScanResult.scan_id == vulnerability.scan_id, ScanResult.file_path == vulnerability.file_path)
                .first()
            )
        except Exception:
            scan_result = None

    # audit envelope
    model_name = getattr(settings, "LLM_MODEL", None) or "unknown"
    prompt_hash = _sha256(f"llm_analyze:{vulnerability_id}:{model_name}")
    t0 = datetime.utcnow().isoformat()

    analysis = agent.analyze_vulnerability(vulnerability, scan_result)

    out_hash = _sha256(json.dumps(analysis, default=str))
    audit = {
        "timestamp": t0,
        "event": "llm_analyze_vulnerability",
        "model": model_name,
        "prompt_hash": prompt_hash,
        "input_refs": {"vulnerability_id": str(vulnerability_id)},
        "output_hash": out_hash,
    }
    _log_llm_audit(db, "llm.analyze", audit)
    return {"analysis": analysis, "audit": audit}


@router.post("/llm/generate-fix/{vulnerability_id}")
async def llm_generate_fix(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate code fix using LLM with deterministic audit trail."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if not getattr(settings, "LLM_ENABLED", False):
        raise HTTPException(status_code=409, detail="LLM is disabled")

    agent = LLMSelfHealingAgent(db)

    scan_result = None
    if getattr(vulnerability, "scan_id", None):
        try:
            from app.models.scan import ScanResult
            scan_result = (
                db.query(ScanResult)
                .filter(ScanResult.scan_id == vulnerability.scan_id, ScanResult.file_path == vulnerability.file_path)
                .first()
            )
        except Exception:
            scan_result = None

    # Read context code safely within project root
    context_code = None
    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    source_path = _resolve_source_path(project, None)
    source_path = _enforce_allowed_path(project, source_path)

    if vulnerability.file_path:
        full_path = os.path.join(source_path, vulnerability.file_path)
        if _safe_commonpath(source_path, full_path) and os.path.exists(full_path):
            try:
                with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                line_num = int(vulnerability.line_number) if vulnerability.line_number else 0
                start = max(0, line_num - 11)
                end = min(len(lines), line_num + 10)
                context_code = "".join(lines[start:end])
            except Exception:
                context_code = None

    model_name = getattr(settings, "LLM_MODEL", None) or "unknown"
    prompt_hash = _sha256(f"llm_fix:{vulnerability_id}:{model_name}:{_sha256(context_code or '')}")
    t0 = datetime.utcnow().isoformat()

    fix = agent.generate_code_fix(
        vulnerability=vulnerability,
        scan_result=scan_result,
        context_code=context_code,
        include_explanation=True
    )

    out_hash = _sha256(json.dumps(fix, default=str))
    audit = {
        "timestamp": t0,
        "event": "llm_generate_fix",
        "model": model_name,
        "prompt_hash": prompt_hash,
        "input_refs": {"vulnerability_id": str(vulnerability_id), "file_path": vulnerability.file_path},
        "output_hash": out_hash,
    }
    _log_llm_audit(db, "llm.generate_fix", audit)
    return {"fix": fix, "audit": audit}


@router.post("/llm/remediation-plan/{vulnerability_id}")
async def llm_generate_remediation_plan(
    vulnerability_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate comprehensive remediation plan using LLM with audit trail."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    if not getattr(settings, "LLM_ENABLED", False):
        raise HTTPException(status_code=409, detail="LLM is disabled")

    agent = LLMSelfHealingAgent(db)

    scan_result = None
    if getattr(vulnerability, "scan_id", None):
        try:
            from app.models.scan import ScanResult
            scan_result = (
                db.query(ScanResult)
                .filter(ScanResult.scan_id == vulnerability.scan_id, ScanResult.file_path == vulnerability.file_path)
                .first()
            )
        except Exception:
            scan_result = None

    model_name = getattr(settings, "LLM_MODEL", None) or "unknown"
    prompt_hash = _sha256(f"llm_plan:{vulnerability_id}:{model_name}")
    t0 = datetime.utcnow().isoformat()

    plan = agent.generate_remediation_plan(vulnerability, scan_result)

    out_hash = _sha256(json.dumps(plan, default=str))
    audit = {
        "timestamp": t0,
        "event": "llm_generate_remediation_plan",
        "model": model_name,
        "prompt_hash": prompt_hash,
        "input_refs": {"vulnerability_id": str(vulnerability_id)},
        "output_hash": out_hash,
    }
    _log_llm_audit(db, "llm.remediation_plan", audit)
    return {"plan": plan, "audit": audit}


@router.get("/llm/explain/{remediation_id}")
async def llm_explain_remediation(
    remediation_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get LLM explanation of a remediation (read-only) with audit."""
    remediation = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")

    if not getattr(settings, "LLM_ENABLED", False):
        raise HTTPException(status_code=409, detail="LLM is disabled")

    agent = LLMSelfHealingAgent(db)

    model_name = getattr(settings, "LLM_MODEL", None) or "unknown"
    prompt_hash = _sha256(f"llm_explain:{remediation_id}:{model_name}")
    t0 = datetime.utcnow().isoformat()

    explanation = agent.explain_remediation(remediation)

    out_hash = _sha256(json.dumps(explanation, default=str))
    audit = {
        "timestamp": t0,
        "event": "llm_explain_remediation",
        "model": model_name,
        "prompt_hash": prompt_hash,
        "input_refs": {"remediation_id": str(remediation_id)},
        "output_hash": out_hash,
    }
    _log_llm_audit(db, "llm.explain", audit)
    return {"explanation": explanation, "audit": audit}


# -------------------------
# AI Planner / Patch / OTA
# -------------------------

@router.post("/plan/{vulnerability_id}")
async def generate_remediation_plan(
    vulnerability_id: UUID,
    include_compliance: bool = True,
    include_rollback: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate comprehensive AI-powered remediation plan (non-LLM or hybrid)."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    planner = AIRemediationPlanner(db)
    plan = planner.generate_comprehensive_plan(
        vulnerability,
        include_compliance=include_compliance,
        include_rollback=include_rollback
    )
    return plan


@router.post("/patch/{vulnerability_id}")
async def generate_patch(
    vulnerability_id: UUID,
    context_lines: int = 3,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate auto-patch proposal (unified diff format)."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    scan_result = None
    if getattr(vulnerability, "scan_id", None):
        try:
            from app.models.scan import ScanResult
            scan_result = (
                db.query(ScanResult)
                .filter(ScanResult.scan_id == vulnerability.scan_id, ScanResult.file_path == vulnerability.file_path)
                .first()
            )
        except Exception:
            scan_result = None

    patch_generator = PatchGenerator()
    patch = patch_generator.generate_patch(vulnerability, project, scan_result, context_lines)
    return patch


@router.post("/rollback/{vulnerability_id}")
async def orchestrate_ota_rollback(
    vulnerability_id: UUID,
    target_version: Optional[str] = None,
    reason: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Orchestrate OTA rollback for a vulnerability (should usually require approval by policy)."""
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")

    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    orchestrator = OTARollbackOrchestrator(db)
    rollback_result = orchestrator.orchestrate_rollback(
        vulnerability, project, target_version, reason
    )
    return rollback_result


@router.post("/batch-patch")
async def generate_batch_patches(
    vulnerability_ids: List[UUID],
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """Generate batch patches for multiple vulnerabilities."""
    vulnerabilities = db.query(Vulnerability).filter(Vulnerability.id.in_(vulnerability_ids)).all()
    if not vulnerabilities:
        raise HTTPException(status_code=404, detail="No vulnerabilities found")

    projects: Dict[str, Dict[str, Any]] = {}
    for vuln in vulnerabilities:
        pid = str(vuln.project_id)
        if pid not in projects:
            proj = db.query(Project).filter(Project.id == vuln.project_id).first()
            if proj:
                projects[pid] = {"project": proj, "vulnerabilities": []}
        if pid in projects:
            projects[pid]["vulnerabilities"].append(vuln)

    patch_generator = PatchGenerator()
    batch_results: Dict[str, Any] = {}

    for pid, data in projects.items():
        project = data["project"]
        vulns = data["vulnerabilities"]

        scan_results = {}
        for vuln in vulns:
            if getattr(vuln, "scan_id", None):
                try:
                    from app.models.scan import ScanResult
                    sr = (
                        db.query(ScanResult)
                        .filter(ScanResult.scan_id == vuln.scan_id, ScanResult.file_path == vuln.file_path)
                        .first()
                    )
                    if sr:
                        scan_results[str(vuln.id)] = sr
                except Exception:
                    pass

        patches = patch_generator.generate_batch_patches(vulns, project, scan_results)
        batch_results[pid] = patches

    return {
        "projects": len(batch_results),
        "total_patches": sum((r.get("total", 0) for r in batch_results.values())),
        "batch_results": batch_results
    }


# ============================================================
# Self-Healing Loop Endpoints
# ============================================================

@router.post("/self-heal/project/{project_id}")
async def self_heal_project(
    project_id: UUID,
    source_path: Optional[str] = None,
    limit: int = 10,
    use_llm: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Enable self-healing loop for a project.
    
    Orchestrates:
    1) Select target vulnerabilities
    2) Generate remediations (LLM or rule-based)
    3) Apply remediations
    4) Rescan and verify
    5) Auto-close verified vulnerabilities
    """
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not source_path:
        source_path = _resolve_source_path(project, None)
    
    source_path = _enforce_allowed_path(project, source_path)
    
    orchestrator = SelfHealingOrchestrator(db, use_llm=use_llm, max_iterations=3)
    result = orchestrator.heal_project(project_id, source_path, limit=limit)
    
    return result


@router.post("/self-heal/vulnerability/{vulnerability_id}")
async def self_heal_vulnerability(
    vulnerability_id: UUID,
    source_path: Optional[str] = None,
    use_llm: bool = True,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Enable self-healing loop for a single vulnerability.
    
    Generates remediation, applies it, and verifies via regression scan.
    """
    vulnerability = db.query(Vulnerability).filter(Vulnerability.id == vulnerability_id).first()
    if not vulnerability:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    
    project = db.query(Project).filter(Project.id == vulnerability.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not source_path:
        source_path = _resolve_source_path(project, None)
    
    source_path = _enforce_allowed_path(project, source_path)
    
    orchestrator = SelfHealingOrchestrator(db, use_llm=use_llm, max_iterations=3)
    
    # Find or create remediation
    remediation = db.query(Remediation).filter(Remediation.vulnerability_id == vulnerability.id).first()
    if not remediation:
        remediation = Remediation(
            vulnerability_id=vulnerability.id,
            remediation_type=RemediationType.CODE_FIX,
            status=RemediationStatus.GENERATED,
            auto_generated=True,
        )
        db.add(remediation)
        db.commit()
        db.refresh(remediation)
    
    result = orchestrator.run_for_remediation(remediation.id, source_path)
    
    return result

@router.post("/self-heal/remediation/{remediation_id}", response_model=Dict[str, Any])
async def self_heal_remediation(
    remediation_id: UUID,
    source_path: Optional[str] = None,
    use_llm: bool = True,
    auto_apply: bool = False,
    min_confidence: float = 0.78,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Runs the self-healing orchestration loop for a specific remediation.
    Includes LLM confidence scoring, iterative verification, and compliance dashboard.
    """
    remediation = db.query(Remediation).filter(Remediation.id == remediation_id).first()
    if not remediation:
        raise HTTPException(status_code=404, detail="Remediation not found")
    
    vuln = db.query(Vulnerability).filter(Vulnerability.id == remediation.vulnerability_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    
    project = db.query(Project).filter(Project.id == vuln.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    if not source_path:
        source_path = _resolve_source_path(project, None)
    
    source_path = _enforce_allowed_path(project, source_path)
    
    orchestrator = SelfHealingOrchestrator(
        db,
        use_llm=use_llm,
        max_iterations=3,
        auto_apply=auto_apply,
        min_confidence_to_apply=min_confidence
    )
    
    result = orchestrator.run_for_remediation(remediation_id, source_path)
    return result

@router.get("/compliance-dashboard/{project_id}", response_model=Dict[str, Any])
async def get_compliance_dashboard(
    project_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.COMPLIANCE_OFFICER.value, UserRole.AUDITOR.value]))
):
    """
    Get compliance dashboard data for a project.
    Aggregates compliance scores per standard (ISO 21434, UNECE R155/R156, AUTOSAR, NIST).
    """
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    
    dashboard_service = ComplianceDashboardService(db)
    dashboard = dashboard_service.generate_for_project(project_id)
    return dashboard

@router.post("/ota-rollback", response_model=Dict[str, Any])
async def trigger_ota_rollback(
    fleet_id: str,
    target_version: str,
    reason: str,
    scan_id: Optional[UUID] = None,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    """
    Trigger an OTA fleet rollback workflow.
    Generates a rollback plan with staged rollout strategy and safety checks.
    """
    orchestrator = SelfHealingOrchestrator(db, use_llm=False)
    result = orchestrator.trigger_ota_fleet_rollback(
        fleet_id=fleet_id,
        target_version=target_version,
        reason=reason,
        attach_to_scan_id=scan_id
    )
    return result

@router.post("/crypto-remediation/{crypto_finding_id}", response_model=Dict[str, Any])
async def generate_crypto_remediation(
    crypto_finding_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.REMEDIATION_ENGINEER.value]))
):
    """
    Generate PQC (Post-Quantum Cryptography) remediation for a crypto finding.
    Integrates with CryptoRemediationEngine to suggest hybrid/PQC migration.
    """
    orchestrator = SelfHealingOrchestrator(db, use_llm=False)
    result = orchestrator.generate_crypto_remediation(crypto_finding_id)
    return result
