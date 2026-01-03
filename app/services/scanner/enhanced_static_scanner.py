"""
Enhanced Static Code Scanner - Detects real threats using semantic analysis.

Upgrades:
- Semantic extraction (strings, endpoints, crypto)
- Signal correlation
- TARA/OTA linking
- Real threat detection (not just pattern matching)
"""

from __future__ import annotations

from typing import List, Dict, Any, Optional
from pathlib import Path
import os

from app.services.scanner.base import BaseScanner
from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.semantic_extractor import SemanticThreatDetector
from app.services.scanner.signal_correlation import SignalCorrelationEngine
from app.services.scanner.detection_adapter import normalize_scan_result


class EnhancedStaticCodeScanner(BaseScanner):
    """
    Enhanced static code scanner with semantic threat detection.
    
    Features:
    - Real threat detection (not just pattern matching)
    - Semantic extraction (secrets, endpoints, crypto)
    - Signal correlation
    - TARA/OTA linking
    """
    
    def __init__(self):
        super().__init__(ScanType.STATIC_CODE)
        self.semantic_detector = SemanticThreatDetector()
        self.correlation_engine = SignalCorrelationEngine()
        self.supported_extensions = {'.c', '.cpp', '.h', '.hpp', '.py', '.java', '.js', '.ts'}
    
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        """Perform enhanced static code scan."""
        config = configuration or {}
        source_path = config.get("source_path") or project.source_path
        
        if not source_path or not os.path.exists(source_path):
            return []
        
        results = []
        
        # 1. Semantic analysis
        semantic_results = self._semantic_scan(source_path, project)
        results.extend(semantic_results)
        
        # 2. Traditional pattern scan (for backward compatibility)
        pattern_results = self._pattern_scan(source_path, project)
        results.extend(pattern_results)
        
        # 3. Correlate signals
        if self.correlation_engine.db:
            correlations = self._correlate_findings(results, project)
            # Add correlation metadata to results
            for result in results:
                if result.scan_metadata:
                    result.scan_metadata["correlations"] = correlations.get("correlations", [])
        
        return results
    
    def _semantic_scan(self, source_path: str, project: Project) -> List[ScanResult]:
        """Perform semantic threat detection."""
        results = []
        
        for root, dirs, files in os.walk(source_path):
            # Skip common directories
            dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules', '__pycache__', '.venv', 'build', 'dist'}]
            
            for file in files:
                file_path = Path(root) / file
                if file_path.suffix not in self.supported_extensions:
                    continue
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    
                    # Analyze with semantic detector
                    analysis = self.semantic_detector.analyze_file(
                        str(file_path.relative_to(source_path)),
                        content
                    )
                    
                    # Convert threats to ScanResults
                    for threat in analysis.get("threats", []):
                        result = normalize_scan_result(
                            rule_id=threat.get("rule_id", "SEMANTIC-UNKNOWN"),
                            rule_name=threat.get("title", "Semantic Threat"),
                            severity=threat.get("severity", "medium"),
                            message=threat.get("description", ""),
                            file_path=analysis["file_path"],
                            line_number=None,  # Semantic findings may span multiple lines
                            raw_data={
                                "threat": threat,
                                "evidence": threat.get("evidence", []),
                                "semantic_analysis": {
                                    "strings": len(analysis["strings"].get("secrets", [])),
                                    "endpoints": len(analysis["endpoints"].get("endpoints", [])),
                                    "crypto_ops": len(analysis["crypto"].get("crypto_operations", [])),
                                },
                            },
                            scan_metadata={
                                "scanner": "EnhancedStaticCodeScanner",
                                "detection_method": "semantic",
                                "platform": getattr(project.platform_type, 'value', str(project.platform_type)),
                            }
                        )
                        results.append(result)
                
                except Exception as e:
                    # Log error but continue
                    continue
        
        return results
    
    def _pattern_scan(self, source_path: str, project: Project) -> List[ScanResult]:
        """Traditional pattern-based scan (backward compatibility)."""
        # Basic security patterns
        patterns = {
            "SEC-001": {
                "name": "Hardcoded Password",
                "pattern": r'password\s*=\s*["\'][^"\']+["\']',
                "severity": "critical",
                "description": "Hardcoded password detected",
            },
            "SEC-002": {
                "name": "SQL Injection Risk",
                "pattern": r'SELECT.*\+.*|query\(.*\+.*\)',
                "severity": "high",
                "description": "Potential SQL injection vulnerability",
            },
            "SEC-003": {
                "name": "Buffer Overflow Risk",
                "pattern": r'strcpy\(|strcat\(|sprintf\(',
                "severity": "high",
                "description": "Unsafe string function usage",
            },
        }
        
        results = []
        
        for root, dirs, files in os.walk(source_path):
            dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules', '__pycache__', '.venv'}]
            
            for file in files:
                file_path = Path(root) / file
                if file_path.suffix not in self.supported_extensions:
                    continue
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        for line_num, line in enumerate(lines, 1):
                            for rule_id, rule in patterns.items():
                                import re
                                if re.search(rule["pattern"], line, re.IGNORECASE):
                                    result = normalize_scan_result(
                                        rule_id=rule_id,
                                        rule_name=rule["name"],
                                        severity=rule["severity"],
                                        message=rule["description"],
                                        file_path=str(file_path.relative_to(source_path)),
                                        line_number=str(line_num),
                                        raw_data={"line": line.strip(), "pattern": rule["pattern"]},
                                        scan_metadata={
                                            "scanner": "EnhancedStaticCodeScanner",
                                            "detection_method": "pattern",
                                            "platform": getattr(project.platform_type, 'value', str(project.platform_type)),
                                        }
                                    )
                                    results.append(result)
                except Exception:
                    continue
        
        return results
    
    def _correlate_findings(
        self,
        findings: List[ScanResult],
        project: Project
    ) -> Dict[str, Any]:
        """Correlate findings with TARA and OTA."""
        if not self.correlation_engine.db:
            return {}
        
        # Convert ScanResults to dict format
        finding_dicts = []
        for f in findings:
            finding_dicts.append({
                "id": str(f.id) if hasattr(f, 'id') else None,
                "rule_id": f.rule_id,
                "title": f.rule_name,
                "description": f.message,
                "severity": f.severity,
                "file_path": f.file_path,
            })
        
        # Get TARA threats for this project
        tara_threats = []
        try:
            from app.models.threat import Threat
            tara_threats = self.correlation_engine.db.query(Threat).filter(
                Threat.project_id == project.id
            ).all()
            tara_threats = [{
                "id": str(t.id),
                "threat_id": str(t.id),
                "title": t.title,
                "description": t.description,
                "attack_scenario": t.attack_scenario,
                "cwe_id": getattr(t, 'cwe_id', None),
            } for t in tara_threats]
        except Exception:
            pass
        
        # Correlate
        return self.correlation_engine.correlate_findings(
            code_findings=finding_dicts,
            tara_threats=tara_threats,
            ota_campaigns=[]  # Can be populated from OTA scans
        )
    
    def supports_platform(self, platform_type: PlatformType) -> bool:
        """Supports all platforms."""
        return True

