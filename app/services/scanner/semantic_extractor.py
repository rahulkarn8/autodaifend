"""
Semantic Extractors - Extract meaningful patterns from code.

Extracts:
- Strings (secrets, URLs, API keys)
- Endpoints (API routes, network interfaces)
- Crypto use (encryption, hashing, signing)
"""

from __future__ import annotations

import re
import hashlib
from typing import List, Dict, Any, Optional, Set, Tuple
from pathlib import Path
import json


class SemanticExtractor:
    """Base class for semantic extraction."""
    
    def __init__(self):
        self.patterns = {}
    
    def extract(self, file_path: str, content: str) -> Dict[str, Any]:
        """Extract semantic information from file content."""
        raise NotImplementedError


class StringExtractor(SemanticExtractor):
    """Extract strings, secrets, URLs, API keys from code."""
    
    def __init__(self):
        super().__init__()
        # Patterns for secrets and sensitive strings
        self.secret_patterns = {
            "api_key": [
                r'api[_-]?key\s*[=:]\s*["\']([^"\']+)["\']',
                r'apikey\s*[=:]\s*["\']([^"\']+)["\']',
                r'API[_-]?KEY\s*[=:]\s*["\']([^"\']+)["\']',
            ],
            "password": [
                r'password\s*[=:]\s*["\']([^"\']+)["\']',
                r'passwd\s*[=:]\s*["\']([^"\']+)["\']',
                r'pwd\s*[=:]\s*["\']([^"\']+)["\']',
            ],
            "secret": [
                r'secret\s*[=:]\s*["\']([^"\']+)["\']',
                r'secret[_-]?key\s*[=:]\s*["\']([^"\']+)["\']',
                r'SECRET\s*[=:]\s*["\']([^"\']+)["\']',
            ],
            "token": [
                r'token\s*[=:]\s*["\']([^"\']+)["\']',
                r'access[_-]?token\s*[=:]\s*["\']([^"\']+)["\']',
                r'auth[_-]?token\s*[=:]\s*["\']([^"\']+)["\']',
            ],
            "url": [
                r'https?://[^\s"\'<>]+',
                r'url\s*[=:]\s*["\']([^"\']+)["\']',
            ],
            "endpoint": [
                r'endpoint\s*[=:]\s*["\']([^"\']+)["\']',
                r'uri\s*[=:]\s*["\']([^"\']+)["\']',
            ],
        }
    
    def extract(self, file_path: str, content: str) -> Dict[str, Any]:
        """Extract strings and secrets."""
        findings = {
            "file_path": file_path,
            "secrets": [],
            "urls": [],
            "endpoints": [],
            "sensitive_strings": [],
        }
        
        lines = content.split('\n')
        for line_num, line in enumerate(lines, 1):
            # Check for secrets
            for secret_type, patterns in self.secret_patterns.items():
                for pattern in patterns:
                    matches = re.finditer(pattern, line, re.IGNORECASE)
                    for match in matches:
                        value = match.group(1) if match.groups() else match.group(0)
                        # Skip if it's a variable name or function call
                        if not value or len(value) < 3:
                            continue
                        
                        finding = {
                            "type": secret_type,
                            "value": value[:50] + "..." if len(value) > 50 else value,
                            "line_number": line_num,
                            "line_content": line.strip()[:100],
                            "severity": "high" if secret_type in ["api_key", "password", "secret", "token"] else "medium",
                        }
                        
                        if secret_type == "url":
                            findings["urls"].append(finding)
                        elif secret_type == "endpoint":
                            findings["endpoints"].append(finding)
                        else:
                            findings["secrets"].append(finding)
                            findings["sensitive_strings"].append(finding)
        
        return findings


class EndpointExtractor(SemanticExtractor):
    """Extract API endpoints, routes, network interfaces."""
    
    def __init__(self):
        super().__init__()
        # Patterns for different frameworks
        self.endpoint_patterns = {
            "flask": [
                r'@app\.route\(["\']([^"\']+)["\']',
                r'@.*\.route\(["\']([^"\']+)["\']',
            ],
            "fastapi": [
                r'@.*\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
                r'@router\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
            ],
            "express": [
                r'app\.(get|post|put|delete)\(["\']([^"\']+)["\']',
                r'router\.(get|post|put|delete)\(["\']([^"\']+)["\']',
            ],
            "generic": [
                r'["\'](/[^"\']+)["\']',  # Path-like strings
                r'endpoint\s*[=:]\s*["\']([^"\']+)["\']',
                r'path\s*[=:]\s*["\']([^"\']+)["\']',
            ],
        }
    
    def extract(self, file_path: str, content: str) -> Dict[str, Any]:
        """Extract endpoints and routes."""
        findings = {
            "file_path": file_path,
            "endpoints": [],
            "framework": None,
        }
        
        lines = content.split('\n')
        for line_num, line in enumerate(lines, 1):
            for framework, patterns in self.endpoint_patterns.items():
                for pattern in patterns:
                    matches = re.finditer(pattern, line, re.IGNORECASE)
                    for match in matches:
                        endpoint = match.group(1) if match.groups() else match.group(0)
                        if not endpoint.startswith('/'):
                            endpoint = '/' + endpoint
                        
                        method = "GET"
                        if len(match.groups()) > 1:
                            method = match.group(1).upper()
                        
                        findings["endpoints"].append({
                            "path": endpoint,
                            "method": method,
                            "framework": framework,
                            "line_number": line_num,
                            "line_content": line.strip()[:100],
                        })
                        
                        if not findings["framework"]:
                            findings["framework"] = framework
        
        return findings


class CryptoExtractor(SemanticExtractor):
    """Extract cryptographic operations (encryption, hashing, signing)."""
    
    def __init__(self):
        super().__init__()
        # Crypto library patterns
        self.crypto_patterns = {
            "openssl": [
                r'EVP_[A-Z_]+',  # OpenSSL EVP functions
                r'AES_[A-Z_]+',
                r'RSA_[A-Z_]+',
                r'EC_KEY_[A-Z_]+',
            ],
            "mbedtls": [
                r'mbedtls_[a-z_]+',
                r'mbedtls_aes_[a-z_]+',
                r'mbedtls_rsa_[a-z_]+',
            ],
            "python_crypto": [
                r'from\s+cryptography\s+import',
                r'from\s+Crypto\s+import',
                r'\.encrypt\(|\.decrypt\(|\.sign\(|\.verify\(',
                r'AES\.|RSA\.|ECDSA\.|SHA256\.',
            ],
            "generic": [
                r'encrypt\(|decrypt\(|hash\(|sign\(|verify\(',
                r'AES|RSA|ECDSA|SHA256|SHA512|MD5',
                r'cipher|hash|digest|signature',
            ],
        }
        
        # Weak crypto patterns
        self.weak_patterns = [
            r'MD5\s*\(',
            r'SHA1\s*\(',
            r'DES\s*\(',
            r'RC4\s*\(',
            r'3DES\s*\(',
        ]
    
    def extract(self, file_path: str, content: str) -> Dict[str, Any]:
        """Extract cryptographic operations."""
        findings = {
            "file_path": file_path,
            "crypto_operations": [],
            "crypto_libraries": set(),
            "weak_crypto": [],
        }
        
        lines = content.split('\n')
        for line_num, line in enumerate(lines, 1):
            # Check for crypto libraries
            for lib_type, patterns in self.crypto_patterns.items():
                for pattern in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        findings["crypto_libraries"].add(lib_type)
                        findings["crypto_operations"].append({
                            "library": lib_type,
                            "operation": pattern,
                            "line_number": line_num,
                            "line_content": line.strip()[:100],
                        })
            
            # Check for weak crypto
            for pattern in self.weak_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings["weak_crypto"].append({
                        "pattern": pattern,
                        "line_number": line_num,
                        "line_content": line.strip()[:100],
                        "severity": "high",
                    })
        
        findings["crypto_libraries"] = list(findings["crypto_libraries"])
        return findings


class SemanticThreatDetector:
    """
    Semantic Threat Detector - Uses semantic extraction to detect real threats.
    
    Combines:
    - String extraction (secrets, URLs)
    - Endpoint extraction (API routes)
    - Crypto extraction (encryption operations)
    - Signal correlation
    """
    
    def __init__(self):
        self.string_extractor = StringExtractor()
        self.endpoint_extractor = EndpointExtractor()
        self.crypto_extractor = CryptoExtractor()
    
    def analyze_file(self, file_path: str, content: str) -> Dict[str, Any]:
        """Analyze a file for semantic threats."""
        results = {
            "file_path": file_path,
            "strings": self.string_extractor.extract(file_path, content),
            "endpoints": self.endpoint_extractor.extract(file_path, content),
            "crypto": self.crypto_extractor.extract(file_path, content),
            "threats": [],
        }
        
        # Correlate findings to identify threats
        threats = self._correlate_signals(results)
        results["threats"] = threats
        
        return results
    
    def _correlate_signals(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Correlate multiple signals to identify threats."""
        threats = []
        
        # Threat: Exposed secrets in code
        if results["strings"]["secrets"]:
            threats.append({
                "rule_id": "SEMANTIC-SECRET-001",
                "severity": "critical",
                "title": "Hardcoded Secrets Detected",
                "description": f"Found {len(results['strings']['secrets'])} potential secrets in code",
                "evidence": results["strings"]["secrets"][:5],  # Limit evidence
            })
        
        # Threat: Weak crypto usage
        if results["crypto"]["weak_crypto"]:
            threats.append({
                "rule_id": "SEMANTIC-CRYPTO-001",
                "severity": "high",
                "title": "Weak Cryptographic Algorithms",
                "description": f"Found {len(results['crypto']['weak_crypto'])} instances of weak crypto",
                "evidence": results["crypto"]["weak_crypto"][:5],
            })
        
        # Threat: Unprotected endpoints
        if results["endpoints"]["endpoints"] and not results["crypto"]["crypto_operations"]:
            threats.append({
                "rule_id": "SEMANTIC-ENDPOINT-001",
                "severity": "medium",
                "title": "Endpoints Without Encryption",
                "description": f"Found {len(results['endpoints']['endpoints'])} endpoints but no encryption",
                "evidence": results["endpoints"]["endpoints"][:5],
            })
        
        return threats

