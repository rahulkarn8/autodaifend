"""
Detection Adapter - Normalizes scanner outputs to standardized ScanResult format.

Features:
- Always sets rule_id
- Always sets file_path
- Generates fingerprint (hash of rule_id + file_path)
- Adapters for OTA, Firmware, Cloud configs, AI models
"""

from __future__ import annotations

import hashlib
import os
from typing import List, Dict, Any, Optional
from pathlib import Path

from app.models.scan import ScanResult, ScanType
from app.models.project import Project


def generate_fingerprint(rule_id: str, file_path: Optional[str]) -> str:
    """
    Generate a fingerprint (hash) from rule_id and file_path.
    This provides a stable identifier for regression comparison.
    """
    key = f"{rule_id}:{file_path or 'NO_FILE'}"
    return hashlib.sha256(key.encode('utf-8')).hexdigest()[:16]


def normalize_scan_result(
    rule_id: str,
    rule_name: str,
    severity: str,
    message: str,
    file_path: Optional[str] = None,
    line_number: Optional[str] = None,
    raw_data: Optional[Dict[str, Any]] = None,
    scan_metadata: Optional[Dict[str, Any]] = None
) -> ScanResult:
    """
    Normalize and create a ScanResult with guaranteed fields.
    
    Always sets:
    - rule_id (required)
    - file_path (normalized, or "UNKNOWN" if not provided)
    - fingerprint (hash of rule_id + file_path)
    """
    # Normalize file_path
    normalized_path = None
    if file_path:
        # Normalize path separators and make relative
        normalized_path = str(Path(file_path).as_posix())
        # Remove leading slashes for consistency
        if normalized_path.startswith('/'):
            normalized_path = normalized_path[1:]
    else:
        normalized_path = "UNKNOWN"
    
    # Ensure rule_id is set
    if not rule_id or rule_id.strip() == "":
        rule_id = "UNKNOWN_RULE"
    
    # Generate fingerprint
    fingerprint = generate_fingerprint(rule_id, normalized_path)
    
    # Build scan_metadata with fingerprint
    metadata = scan_metadata or {}
    metadata['fingerprint'] = fingerprint
    metadata['normalized_path'] = normalized_path
    
    return ScanResult(
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        file_path=normalized_path,
        line_number=str(line_number) if line_number else None,
        message=message,
        raw_data=raw_data or {},
        scan_metadata=metadata
    )


# ============================================================
# Detector Adapters
# ============================================================

class OTADetectorAdapter:
    """Adapter for OTA scanner outputs."""
    
    @staticmethod
    def adapt(
        finding: Dict[str, Any],
        source_path: str,
        project: Project
    ) -> ScanResult:
        """
        Adapt OTA scanner finding to normalized ScanResult.
        
        Expected finding format:
        {
            "rule_id": "OTA-001",
            "rule_name": "Missing OTA authentication",
            "severity": "critical",
            "message": "...",
            "file_path": "ota_config.yml",
            "line_number": 42,
            "raw_data": {...}
        }
        """
        rule_id = finding.get("rule_id") or finding.get("id") or "OTA-UNKNOWN"
        rule_name = finding.get("rule_name") or finding.get("name") or "OTA Finding"
        severity = finding.get("severity", "medium").lower()
        message = finding.get("message") or finding.get("description") or rule_name
        file_path = finding.get("file_path") or finding.get("path")
        line_number = finding.get("line_number") or finding.get("line")
        raw_data = finding.get("raw_data") or finding
        
        return normalize_scan_result(
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            message=message,
            file_path=file_path,
            line_number=str(line_number) if line_number else None,
            raw_data=raw_data,
            scan_metadata={
                "scanner": "OTASecurityScanner",
                "scan_type": ScanType.OTA.value,
                "platform": getattr(project.platform_type, 'value', str(project.platform_type))
            }
        )


class FirmwareDetectorAdapter:
    """Adapter for Firmware scanner outputs."""
    
    @staticmethod
    def adapt(
        finding: Dict[str, Any],
        source_path: str,
        project: Project
    ) -> ScanResult:
        """
        Adapt Firmware scanner finding to normalized ScanResult.
        
        Expected finding format:
        {
            "rule_id": "FW-001",
            "rule_name": "Hardcoded secret",
            "severity": "high",
            "message": "...",
            "file_path": "firmware.bin",
            "offset": 0x1234,
            "raw_data": {...}
        }
        """
        rule_id = finding.get("rule_id") or finding.get("id") or "FW-UNKNOWN"
        rule_name = finding.get("rule_name") or finding.get("name") or "Firmware Finding"
        severity = finding.get("severity", "medium").lower()
        message = finding.get("message") or finding.get("description") or rule_name
        file_path = finding.get("file_path") or finding.get("path") or finding.get("firmware_path")
        
        # Firmware scanners may use offset instead of line_number
        line_number = finding.get("line_number") or finding.get("offset")
        if line_number and isinstance(line_number, (int, hex)):
            line_number = str(line_number)
        
        raw_data = finding.get("raw_data") or finding
        
        return normalize_scan_result(
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            message=message,
            file_path=file_path,
            line_number=line_number,
            raw_data=raw_data,
            scan_metadata={
                "scanner": "FirmwareScanner",
                "scan_type": ScanType.FIRMWARE.value,
                "platform": getattr(project.platform_type, 'value', str(project.platform_type))
            }
        )


class CloudConfigDetectorAdapter:
    """Adapter for Cloud/Backend scanner outputs."""
    
    @staticmethod
    def adapt(
        finding: Dict[str, Any],
        source_path: str,
        project: Project
    ) -> ScanResult:
        """
        Adapt Cloud/Backend scanner finding to normalized ScanResult.
        
        Expected finding format:
        {
            "rule_id": "CLOUD-001",
            "rule_name": "Insecure S3 bucket",
            "severity": "high",
            "message": "...",
            "file_path": "cloud_config.json",
            "line_number": 15,
            "raw_data": {...}
        }
        """
        rule_id = finding.get("rule_id") or finding.get("id") or "CLOUD-UNKNOWN"
        rule_name = finding.get("rule_name") or finding.get("name") or "Cloud Finding"
        severity = finding.get("severity", "medium").lower()
        message = finding.get("message") or finding.get("description") or rule_name
        file_path = finding.get("file_path") or finding.get("path") or finding.get("config_path")
        line_number = finding.get("line_number") or finding.get("line")
        raw_data = finding.get("raw_data") or finding
        
        return normalize_scan_result(
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            message=message,
            file_path=file_path,
            line_number=str(line_number) if line_number else None,
            raw_data=raw_data,
            scan_metadata={
                "scanner": "CloudBackendScanner",
                "scan_type": ScanType.CLOUD_BACKEND.value,
                "platform": getattr(project.platform_type, 'value', str(project.platform_type))
            }
        )


class AIModelDetectorAdapter:
    """Adapter for AI/Autonomous scanner outputs."""
    
    @staticmethod
    def adapt(
        finding: Dict[str, Any],
        source_path: str,
        project: Project
    ) -> ScanResult:
        """
        Adapt AI/Autonomous scanner finding to normalized ScanResult.
        
        Expected finding format:
        {
            "rule_id": "AI-001",
            "rule_name": "Model poisoning risk",
            "severity": "high",
            "message": "...",
            "file_path": "model.pkl",
            "line_number": None,
            "raw_data": {...}
        }
        """
        rule_id = finding.get("rule_id") or finding.get("id") or "AI-UNKNOWN"
        rule_name = finding.get("rule_name") or finding.get("name") or "AI Finding"
        severity = finding.get("severity", "medium").lower()
        message = finding.get("message") or finding.get("description") or rule_name
        file_path = finding.get("file_path") or finding.get("path") or finding.get("model_path")
        line_number = finding.get("line_number") or finding.get("line")
        raw_data = finding.get("raw_data") or finding
        
        return normalize_scan_result(
            rule_id=rule_id,
            rule_name=rule_name,
            severity=severity,
            message=message,
            file_path=file_path,
            line_number=str(line_number) if line_number else None,
            raw_data=raw_data,
            scan_metadata={
                "scanner": "AIAutonomousScanner",
                "scan_type": ScanType.AI_AUTONOMOUS.value,
                "platform": getattr(project.platform_type, 'value', str(project.platform_type))
            }
        )


# ============================================================
# Universal Adapter Factory
# ============================================================

class DetectionAdapterFactory:
    """Factory for getting the appropriate detector adapter."""
    
    _adapters = {
        ScanType.OTA: OTADetectorAdapter,
        ScanType.FIRMWARE: FirmwareDetectorAdapter,
        ScanType.CLOUD_BACKEND: CloudConfigDetectorAdapter,
        ScanType.AI_AUTONOMOUS: AIModelDetectorAdapter,
    }
    
    @classmethod
    def get_adapter(cls, scan_type: ScanType):
        """Get adapter for scan type."""
        return cls._adapters.get(scan_type)
    
    @classmethod
    def adapt_findings(
        cls,
        findings: List[Dict[str, Any]],
        scan_type: ScanType,
        source_path: str,
        project: Project
    ) -> List[ScanResult]:
        """
        Adapt a list of findings to normalized ScanResult objects.
        
        If no specific adapter exists, uses generic normalization.
        """
        adapter_class = cls.get_adapter(scan_type)
        
        results = []
        for finding in findings:
            if adapter_class:
                result = adapter_class.adapt(finding, source_path, project)
            else:
                # Generic adapter for unknown scan types
                result = normalize_scan_result(
                    rule_id=finding.get("rule_id") or finding.get("id") or "UNKNOWN",
                    rule_name=finding.get("rule_name") or finding.get("name") or "Finding",
                    severity=finding.get("severity", "medium").lower(),
                    message=finding.get("message") or finding.get("description") or "Security finding",
                    file_path=finding.get("file_path") or finding.get("path"),
                    line_number=finding.get("line_number") or finding.get("line"),
                    raw_data=finding.get("raw_data") or finding,
                    scan_metadata={
                        "scanner": "Generic",
                        "scan_type": scan_type.value,
                        "platform": getattr(project.platform_type, 'value', str(project.platform_type))
                    }
                )
            results.append(result)
        
        return results

