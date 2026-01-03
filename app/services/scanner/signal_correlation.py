"""
Signal Correlation Engine - Correlate findings across scans to identify patterns.

Links:
- Code findings → TARA → OTA
- Multiple signals → Composite threats
- Temporal patterns → Attack chains
"""

from __future__ import annotations

from typing import List, Dict, Any, Optional, Set, Tuple
from datetime import datetime
from collections import defaultdict
import hashlib


class SignalCorrelationEngine:
    """
    Correlates signals from multiple sources to identify threats.
    
    Features:
    - Links code findings to TARA threats
    - Links findings to OTA campaigns
    - Identifies attack chains
    - Detects composite threats
    """
    
    def __init__(self, db=None):
        self.db = db
        self.correlation_rules = []
        self._initialize_rules()
    
    def _initialize_rules(self):
        """Initialize correlation rules."""
        # Rule: Code finding → TARA threat
        self.correlation_rules.append({
            "name": "code_to_tara",
            "pattern": lambda finding, threat: (
                finding.get("cwe_id") == threat.get("cwe_id") or
                finding.get("rule_id", "").upper() in threat.get("attack_scenario", "").upper()
            ),
            "link_type": "TARA_THREAT",
        })
        
        # Rule: TARA threat → OTA campaign
        self.correlation_rules.append({
            "name": "tara_to_ota",
            "pattern": lambda threat, ota: (
                "ota" in threat.get("asset", "").lower() or
                "update" in threat.get("attack_scenario", "").lower()
            ),
            "link_type": "OTA_CAMPAIGN",
        })
        
        # Rule: Multiple findings → Composite threat
        self.correlation_rules.append({
            "name": "composite_threat",
            "pattern": lambda findings: len(findings) >= 3,
            "link_type": "COMPOSITE",
        })
    
    def correlate_findings(
        self,
        code_findings: List[Dict[str, Any]],
        tara_threats: List[Dict[str, Any]] = None,
        ota_campaigns: List[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Correlate findings across different sources.
        
        Returns:
        {
            "correlations": [...],
            "attack_chains": [...],
            "composite_threats": [...],
        }
        """
        correlations = []
        attack_chains = []
        composite_threats = []
        
        # Link code findings → TARA
        if tara_threats:
            for finding in code_findings:
                for threat in tara_threats:
                    if self._matches_rule("code_to_tara", finding, threat):
                        correlations.append({
                            "source": "code_finding",
                            "source_id": finding.get("id") or finding.get("rule_id"),
                            "target": "tara_threat",
                            "target_id": threat.get("id") or threat.get("threat_id"),
                            "link_type": "TARA_THREAT",
                            "confidence": self._calculate_confidence(finding, threat),
                        })
        
        # Link TARA → OTA
        if tara_threats and ota_campaigns:
            for threat in tara_threats:
                for ota in ota_campaigns:
                    if self._matches_rule("tara_to_ota", threat, ota):
                        correlations.append({
                            "source": "tara_threat",
                            "source_id": threat.get("id") or threat.get("threat_id"),
                            "target": "ota_campaign",
                            "target_id": ota.get("id") or ota.get("campaign_id"),
                            "link_type": "OTA_CAMPAIGN",
                            "confidence": self._calculate_confidence(threat, ota),
                        })
        
        # Identify composite threats
        if len(code_findings) >= 3:
            composite = self._identify_composite_threat(code_findings)
            if composite:
                composite_threats.append(composite)
        
        # Build attack chains
        attack_chains = self._build_attack_chains(correlations)
        
        return {
            "correlations": correlations,
            "attack_chains": attack_chains,
            "composite_threats": composite_threats,
            "generated_at": datetime.utcnow().isoformat(),
        }
    
    def _matches_rule(self, rule_name: str, *args) -> bool:
        """Check if a correlation rule matches."""
        for rule in self.correlation_rules:
            if rule["name"] == rule_name:
                try:
                    return rule["pattern"](*args)
                except Exception:
                    return False
        return False
    
    def _calculate_confidence(self, source: Dict[str, Any], target: Dict[str, Any]) -> float:
        """Calculate confidence score for a correlation."""
        score = 0.0
        
        # Exact match on identifiers
        if source.get("cwe_id") == target.get("cwe_id"):
            score += 0.5
        if source.get("rule_id") == target.get("rule_id"):
            score += 0.3
        
        # Keyword overlap
        source_text = " ".join([
            str(source.get("title", "")),
            str(source.get("description", "")),
            str(source.get("attack_scenario", "")),
        ]).lower()
        
        target_text = " ".join([
            str(target.get("title", "")),
            str(target.get("description", "")),
            str(target.get("attack_scenario", "")),
        ]).lower()
        
        common_words = set(source_text.split()) & set(target_text.split())
        if common_words:
            score += min(0.2, len(common_words) * 0.05)
        
        return min(1.0, score)
    
    def _identify_composite_threat(self, findings: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Identify composite threats from multiple findings."""
        if len(findings) < 3:
            return None
        
        # Group by severity
        by_severity = defaultdict(list)
        for f in findings:
            sev = f.get("severity", "medium").lower()
            by_severity[sev].append(f)
        
        # If we have multiple critical/high findings, it's a composite threat
        critical_high = by_severity.get("critical", []) + by_severity.get("high", [])
        if len(critical_high) >= 2:
            return {
                "rule_id": "COMPOSITE-THREAT-001",
                "severity": "critical",
                "title": "Composite Threat Detected",
                "description": f"Multiple related findings ({len(findings)}) indicate a coordinated attack vector",
                "findings": [f.get("rule_id") or f.get("id") for f in findings[:10]],
                "count": len(findings),
            }
        
        return None
    
    def _build_attack_chains(self, correlations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Build attack chains from correlations."""
        chains = []
        
        # Group correlations by source
        by_source = defaultdict(list)
        for corr in correlations:
            by_source[corr["source"]].append(corr)
        
        # Build chains: code → tara → ota
        code_corrs = by_source.get("code_finding", [])
        for code_corr in code_corrs:
            if code_corr["target"] == "tara_threat":
                tara_id = code_corr["target_id"]
                # Find OTA correlations for this TARA threat
                tara_corrs = [c for c in correlations if c.get("source_id") == tara_id and c.get("target") == "ota_campaign"]
                if tara_corrs:
                    chains.append({
                        "chain_id": hashlib.md5(f"{code_corr['source_id']}-{tara_id}-{tara_corrs[0]['target_id']}".encode()).hexdigest()[:16],
                        "steps": [
                            {"type": "code_finding", "id": code_corr["source_id"]},
                            {"type": "tara_threat", "id": tara_id},
                            {"type": "ota_campaign", "id": tara_corrs[0]["target_id"]},
                        ],
                        "confidence": min(code_corr.get("confidence", 0), tara_corrs[0].get("confidence", 0)),
                    })
        
        return chains
    
    def link_finding_to_tara(
        self,
        finding: Dict[str, Any],
        tara_threats: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Link a code finding to TARA threats."""
        links = []
        for threat in tara_threats:
            if self._matches_rule("code_to_tara", finding, threat):
                links.append({
                    "finding_id": finding.get("id") or finding.get("rule_id"),
                    "threat_id": threat.get("id") or threat.get("threat_id"),
                    "confidence": self._calculate_confidence(finding, threat),
                })
        return links
    
    def link_threat_to_ota(
        self,
        threat: Dict[str, Any],
        ota_campaigns: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Link a TARA threat to OTA campaigns."""
        links = []
        for ota in ota_campaigns:
            if self._matches_rule("tara_to_ota", threat, ota):
                links.append({
                    "threat_id": threat.get("id") or threat.get("threat_id"),
                    "campaign_id": ota.get("id") or ota.get("campaign_id"),
                    "confidence": self._calculate_confidence(threat, ota),
                })
        return links

