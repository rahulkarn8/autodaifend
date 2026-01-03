"""
Scan execution and management endpoints (Automotive-grade hardened).

FIXES APPLIED:
- Per-scan timeout event (no global race)
- Timer thread no longer mutates DB
- Scanner/platform compatibility enforcement
- ScanResult schema-tolerant adapter
- Safe timeout handling
- Minor hardening & consistency fixes
"""

from __future__ import annotations

import os
import threading
from datetime import datetime
from typing import List, Optional, Dict, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status, BackgroundTasks
from sqlalchemy.orm import Session
from pydantic import BaseModel, model_validator

from app.core.database import get_db, SessionLocal
from app.core.security import get_current_user, require_role
from app.core.config import settings

from app.models.project import Project, PlatformType
from app.models.scan import Scan, ScanType, ScanStatus, ScanResult
from app.models.user import UserRole

from app.services.scanner.static_code_scanner import StaticCodeScanner
from app.services.scanner.enhanced_static_scanner import EnhancedStaticCodeScanner
from app.services.scanner.signal_correlation import SignalCorrelationEngine
from app.services.scanner.detection_adapter import normalize_scan_result
from app.services.scanner.firmware_scanner import FirmwareScanner
from app.services.scanner.automotive_scanner import AutomotiveSecurityScanner
from app.services.scanner.v2x_scanner import V2XSecurityScanner
from app.services.scanner.ota_scanner import OTASecurityScanner
from app.services.scanner.crypto_inventory_scanner import CryptoInventoryScanner
from app.services.scanner.runtime_behavioral_scanner import RuntimeBehavioralScanner
from app.services.scanner.automated_tara_scanner import AutomatedTARAScanner
from app.services.scanner.cloud_backend_scanner import CloudBackendScanner
from app.services.scanner.ai_autonomous_scanner import AIAutonomousScanner

router = APIRouter()

# ---------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------

class ScanCreate(BaseModel):
    project_id: UUID
    scan_type: ScanType
    configuration: Optional[Dict[str, Any]] = None


class ScanResponse(BaseModel):
    id: UUID
    project_id: UUID
    scan_type: str
    status: str
    started_at: Optional[str]
    completed_at: Optional[str]
    scanner_version: Optional[str]
    error_message: Optional[str]
    created_at: str

    class Config:
        from_attributes = True

    @model_validator(mode="before")
    @classmethod
    def serialize(cls, data):
        if hasattr(data, "__dict__"):
            return {
                "id": data.id,
                "project_id": data.project_id,
                "scan_type": data.scan_type.value,
                "status": data.status.value,
                "started_at": data.started_at.isoformat() if data.started_at else None,
                "completed_at": data.completed_at.isoformat() if data.completed_at else None,
                "scanner_version": data.scanner_version,
                "error_message": data.error_message,
                "created_at": data.created_at.isoformat(),
            }
        return data


class ScanResultResponse(BaseModel):
    id: UUID
    scan_id: UUID
    rule_id: str
    rule_name: str
    severity: str
    file_path: Optional[str]
    line_number: Optional[str]
    message: str

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------
# API Endpoints
# ---------------------------------------------------------------------

@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
async def create_scan(
    scan_data: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value]))
):
    project = db.query(Project).filter(Project.id == scan_data.project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    scan = Scan(
        project_id=scan_data.project_id,
        scan_type=scan_data.scan_type,
        status=ScanStatus.PENDING,
        configuration=scan_data.configuration or {}
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    background_tasks.add_task(execute_scan, scan.id)
    return scan


# ---------------------------------------------------------------------
# Background Scan Executor (Hardened)
# ---------------------------------------------------------------------

def execute_scan(scan_id: UUID):
    db = SessionLocal()
    timeout_timer = None
    timeout_triggered = threading.Event()

    try:
        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .with_for_update()
            .first()
        )
        if not scan or scan.status in {ScanStatus.COMPLETED, ScanStatus.FAILED}:
            return

        project = db.query(Project).filter(Project.id == scan.project_id).first()
        if not project:
            scan.status = ScanStatus.FAILED
            scan.error_message = "Project not found"
            db.commit()
            return

        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.utcnow()
        db.commit()

        # Watchdog (event only — no DB writes here)
        timeout_seconds = getattr(settings, "SCAN_TIMEOUT_SECONDS", 1800)

        def timeout_callback():
            timeout_triggered.set()

        timeout_timer = threading.Timer(timeout_seconds, timeout_callback)
        timeout_timer.start()

        # Scanner selection (use enhanced scanner for static code when available)
        platform = project.platform_type
        use_enhanced = scan_config.get("use_enhanced_scanner", True)  # Default to enhanced
        
        scanner = {
            ScanType.V2X: V2XSecurityScanner,
            ScanType.OTA: OTASecurityScanner,
            ScanType.FIRMWARE: FirmwareScanner,
            ScanType.CRYPTO_INVENTORY: CryptoInventoryScanner,
            ScanType.RUNTIME_BEHAVIORAL: RuntimeBehavioralScanner,
            ScanType.AUTOMATED_TARA: AutomatedTARAScanner,
            ScanType.CLOUD_BACKEND: CloudBackendScanner,
            ScanType.AI_AUTONOMOUS: AIAutonomousScanner,
            ScanType.STATIC_CODE: (
                AutomotiveSecurityScanner
                if platform in {PlatformType.AUTOSAR_ADAPTIVE, PlatformType.ROS2, PlatformType.MIXED}
                else (EnhancedStaticCodeScanner if use_enhanced else StaticCodeScanner)
            ),
        }.get(scan.scan_type)

        if not scanner:
            raise ValueError(f"Unsupported scan type {scan.scan_type}")

        scanner = scanner()

        # Platform compatibility enforcement
        if not scanner.supports_platform(platform):
            raise ValueError(
                f"{scanner.__class__.__name__} does not support platform {platform}"
            )

        # Resolve & sandbox source path
        scan_config = scan.configuration or {}
        source_path = (scan_config.get("source_path") or project.source_path or "").strip()
        if not source_path:
            raise ValueError("Invalid or missing source_path")

        source_path = os.path.abspath(os.path.expanduser(source_path))
        if not os.path.isdir(source_path):
            raise ValueError(f"Source path is not a directory: {source_path}")

        scan_work_dir = getattr(settings, "SCAN_WORK_DIR", None)
        if scan_work_dir:
            work_dir = os.path.abspath(os.path.expanduser(scan_work_dir))
            if not source_path.startswith(work_dir):
                raise ValueError("Source path outside allowed workspace")

        scan_config["source_path"] = source_path

        if timeout_triggered.is_set():
            raise TimeoutError("Scan execution timed out")

        results = scanner.scan(project, scan_config)

        if timeout_triggered.is_set():
            raise TimeoutError("Scan execution timed out")

        # Normalize results using detection adapter
        normalized_results = []
        for r in results:
            # Ensure fingerprint is set
            if not hasattr(r, 'fingerprint') or not r.fingerprint:
                from app.services.scanner.detection_adapter import generate_fingerprint
                fingerprint = generate_fingerprint(r.rule_id, r.file_path)
                if r.scan_metadata:
                    r.scan_metadata['fingerprint'] = fingerprint
                else:
                    r.scan_metadata = {'fingerprint': fingerprint}
                r.fingerprint = fingerprint
            
            r.scan_id = scan.id
            normalized_results.append(r)
            db.add(r)

        # Optional: Enhance explanations with LLM (if enabled in config)
        try:
            enhance_explanations = scan_config.get("enhance_explanations", False)
            if enhance_explanations:
                from app.services.scanner.llm_explanation_enhancer import LLMExplanationEnhancer
                enhancer = LLMExplanationEnhancer(db=db)
                for r in normalized_results:
                    try:
                        enhanced = enhancer.enhance_scan_result_explanation(r)
                        # Store enhanced explanation in scan_metadata
                        if r.scan_metadata:
                            r.scan_metadata["enhanced_explanation"] = enhanced
                        else:
                            r.scan_metadata = {"enhanced_explanation": enhanced}
                    except Exception:
                        # Enhancement is optional, don't fail the scan
                        pass
                db.commit()
        except Exception:
            # Enhancement is optional, don't fail the scan
            pass

        if not normalized_results:
            scan.error_message = "Scan completed with zero findings"

        scan.status = ScanStatus.COMPLETED
        scan.completed_at = datetime.utcnow()
        scan.scanner_version = getattr(scanner, "version", "unknown")
        db.commit()
        
        # Signal correlation (link findings to TARA/OTA)
        try:
            correlation_engine = SignalCorrelationEngine()
            finding_dicts = [{
                "id": str(r.id),
                "rule_id": r.rule_id,
                "title": r.rule_name,
                "description": r.message,
                "severity": r.severity,
                "file_path": r.file_path,
            } for r in normalized_results]
            
            # Get TARA threats for correlation
            from app.models.threat import Threat
            tara_threats = db.query(Threat).filter(Threat.project_id == project.id).all()
            tara_dicts = [{
                "id": str(t.id),
                "threat_id": str(t.id),
                "title": t.title,
                "description": t.description,
                "attack_scenario": t.attack_scenario,
                "cwe_id": getattr(t, 'cwe_id', None),
            } for t in tara_threats]
            
            correlations = correlation_engine.correlate_findings(
                code_findings=finding_dicts,
                tara_threats=tara_dicts,
                ota_campaigns=[]  # Can be populated from OTA scans
            )
            
            # Store correlations in scan metadata
            if scan.configuration:
                scan.configuration['correlations'] = correlations
            else:
                scan.configuration = {'correlations': correlations}
            db.commit()
        except Exception as corr_err:
            # Correlation is optional, don't fail the scan
            print(f"[WARN] Signal correlation failed: {corr_err}")

        # ---------------- Vulnerability materialization ----------------
        try:
            from app.models.vulnerability import (
                Vulnerability, VulnerabilitySeverity, VulnerabilityStatus
            )

            scan_results = db.query(ScanResult).filter(ScanResult.scan_id == scan.id).all()
            severity_map = {
                "critical": VulnerabilitySeverity.CRITICAL,
                "high": VulnerabilitySeverity.HIGH,
                "medium": VulnerabilitySeverity.MEDIUM,
                "low": VulnerabilitySeverity.LOW,
                "info": VulnerabilitySeverity.INFO,
            }

            for sr in scan_results:
                title = sr.rule_name
                description = sr.message
                metadata = sr.scan_metadata or {}

                vuln = Vulnerability(
                    project_id=project.id,
                    scan_id=scan.id,
                    title=title,
                    description=description,
                    severity=severity_map.get(sr.severity.lower(), VulnerabilitySeverity.MEDIUM),
                    status=VulnerabilityStatus.OPEN,
                    cwe_id=(metadata or {}).get("cwe_id"),
                    file_path=sr.file_path,
                    line_number=sr.line_number,
                    component=metadata.get("component"),
                    attack_scenario=metadata.get("attack_scenario"),
                    impact=metadata.get("impact"),
                    raw_data={"rule_id": sr.rule_id, "scan_result_id": str(sr.id)},
                )
                db.add(vuln)

            db.commit()
        except Exception as ve:
            db.rollback()
            print(f"[WARN] Vulnerability creation failed: {ve}")
        
        # ---------------- Auto-generate compliance checks ----------------
        try:
            from app.services.compliance.engine import ComplianceEngine
            from app.models.compliance import ComplianceStandard
            
            compliance_engine = ComplianceEngine(db)
            # Generate compliance checks for all standards
            for standard in ComplianceStandard:
                try:
                    checks = compliance_engine.check_compliance(project, standard)
                    for check in checks:
                        db.add(check)
                    db.commit()
                    if checks:
                        print(f"[INFO] Generated {len(checks)} compliance checks for {standard.value}")
                except Exception as comp_err:
                    db.rollback()
                    print(f"[WARN] Compliance check generation failed for {standard.value}: {comp_err}")
        except Exception as comp_gen_err:
            print(f"[WARN] Compliance check generation failed: {comp_gen_err}")

    except TimeoutError as te:
        scan.status = ScanStatus.FAILED
        scan.error_message = str(te)
        scan.completed_at = datetime.utcnow()
        db.commit()

    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.error_message = f"Scan failed: {e}"
        scan.completed_at = datetime.utcnow()
        db.commit()

    finally:
        if timeout_timer:
            timeout_timer.cancel()
        db.close()


# ---------------------------------------------------------------------
# Query APIs
# ---------------------------------------------------------------------

@router.get("", response_model=List[ScanResponse])
async def list_scans(
    project_id: Optional[UUID] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    q = db.query(Scan)
    if project_id:
        q = q.filter(Scan.project_id == project_id)
    return q.offset(skip).limit(limit).all()


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(
    scan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/{scan_id}/results", response_model=List[ScanResultResponse])
async def get_scan_results(
    scan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return db.query(ScanResult).filter(ScanResult.scan_id == scan_id).all()


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(
    scan_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value]))
):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(status_code=400, detail="Cannot delete running scan")
    db.delete(scan)
    db.commit()
