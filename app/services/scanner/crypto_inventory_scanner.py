"""Cryptographic Inventory Scanner for Quantum-Ready Crypto Suite (Upgraded)."""

import os
import re
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime

from app.services.scanner.base import BaseScanner
from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType


class CryptoInventoryScanner(BaseScanner):
    """
    Scanner that detects cryptographic algorithm usage in code/configs and evaluates quantum readiness.
    - Classic crypto detection (RSA/ECC/TLS etc.)
    - PQC detection (ML-KEM/Kyber, ML-DSA/Dilithium, Falcon, SPHINCS+)
    - Hybrid crypto detection (classic + PQC coexistence)
    - Crypto-BOM generation
    - ISO/SAE 21434 clause tagging via scan_metadata
    """

    def __init__(self):
        super().__init__(ScanType.CRYPTO_INVENTORY)
        self.scanner_name = "Crypto Inventory Scanner"
        self.scanner_version = "2.0.0"
        self.detection_rules = self._load_detection_rules()

    def supports_platform(self, platform_type: PlatformType) -> bool:
        return True

    # ----------------------------
    # Rule library
    # ----------------------------

    def _load_detection_rules(self) -> List[Dict[str, Any]]:
        """
        Each rule must define:
        - rule_id, name, pattern, languages, libraries, algorithm, quantum_weak, usage
        Optional:
        - iso_21434_ref, pqc_family, hybrid_signal, severity_override
        """
        return [
            # ----------------------------
            # Classic crypto (quantum-weak public key)
            # ----------------------------
            {
                "rule_id": "CRYPTO-001",
                "name": "RSA Key / RSA API Usage",
                "pattern": r"\bRSA_generate_key(_ex)?\s*\(|\bRSA_new\s*\(|RSA_public_encrypt|RSA_private_decrypt|\bEVP_PKEY_RSA\b",
                "languages": ["c", "cpp"],
                "libraries": ["OpenSSL"],
                "algorithm": "RSA",
                "quantum_weak": True,
                "usage": "key_exchange",
                "iso_21434_ref": "ISO/SAE 21434: Clause 9 (Concept), Clause 10 (Product Dev)",
            },
            {
                "rule_id": "CRYPTO-002",
                "name": "ECDSA Signing",
                "pattern": r"\bECDSA_sign\s*\(|\bECDSA_do_sign\s*\(|ECDSA_SIG_new|\bEVP_PKEY_EC\b|\bEVP_DigestSign(Init|Update|Final)\b",
                "languages": ["c", "cpp"],
                "libraries": ["OpenSSL", "mbedTLS"],
                "algorithm": "ECDSA",
                "quantum_weak": True,
                "usage": "signing",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },
            {
                "rule_id": "CRYPTO-003",
                "name": "ECDH Key Exchange",
                "pattern": r"\bECDH_compute_key\s*\(|ECDH_derive_key|\bEVP_PKEY_derive\b|ecdh_compute_shared",
                "languages": ["c", "cpp"],
                "libraries": ["OpenSSL", "mbedTLS", "wolfSSL"],
                "algorithm": "ECDH",
                "quantum_weak": True,
                "usage": "key_exchange",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 9 (Risk)",
            },

            # ----------------------------
            # Symmetric / hashing (generally quantum-resistant at adequate sizes)
            # ----------------------------
            {
                "rule_id": "CRYPTO-004",
                "name": "AES Encryption",
                "pattern": r"\bAES_(encrypt|decrypt)\s*\(|AES_set_(en|de)crypt_key|AES_cbc_encrypt|\bEVP_aes_(128|192|256)_(gcm|cbc)\b",
                "languages": ["c", "cpp"],
                "libraries": ["OpenSSL", "mbedTLS", "wolfSSL"],
                "algorithm": "AES",
                "quantum_weak": False,
                "usage": "encryption",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },
            {
                "rule_id": "CRYPTO-005",
                "name": "Hashing (SHA/SHA1 flagged)",
                "pattern": r"\bSHA1\s*\(|\bSHA256\s*\(|\bSHA512\s*\(|SHA1_Init|SHA256_Init|SHA512_Init|\bEVP_sha(1|256|512)\b",
                "languages": ["c", "cpp"],
                "libraries": ["OpenSSL", "mbedTLS", "wolfSSL"],
                "algorithm": "SHA",
                "quantum_weak": False,
                "usage": "hashing",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },
            {
                "rule_id": "CRYPTO-005A",
                "name": "SHA1 Usage (Deprecated)",
                "pattern": r"\bSHA1\b|\bEVP_sha1\b",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["OpenSSL", "mbedTLS", "cryptography", "TLS"],
                "algorithm": "SHA1",
                "quantum_weak": False,
                "usage": "hashing",
                "severity_override": "high",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },

            # ----------------------------
            # Python crypto libs
            # ----------------------------
            {
                "rule_id": "CRYPTO-006",
                "name": "Python RSA (cryptography)",
                "pattern": r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+rsa|rsa\.generate_private_key|RSAPrivateKey",
                "languages": ["python"],
                "libraries": ["cryptography"],
                "algorithm": "RSA",
                "quantum_weak": True,
                "usage": "key_exchange",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },
            {
                "rule_id": "CRYPTO-007",
                "name": "Python ECC/ECDSA (cryptography)",
                "pattern": r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+ec|ec\.generate_private_key|ECDSA\(",
                "languages": ["python"],
                "libraries": ["cryptography"],
                "algorithm": "ECDSA",
                "quantum_weak": True,
                "usage": "signing",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },
            {
                "rule_id": "CRYPTO-008",
                "name": "Python PyOpenSSL RSA",
                "pattern": r"from\s+OpenSSL\.crypto\s+import|TYPE_RSA|generate_key",
                "languages": ["python"],
                "libraries": ["PyOpenSSL"],
                "algorithm": "RSA",
                "quantum_weak": True,
                "usage": "key_exchange",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },

            # ----------------------------
            # TLS config / cipher suite risk detection
            # ----------------------------
            {
                "rule_id": "CRYPTO-009",
                "name": "TLS RSA Cipher Suites (Quantum-Weak)",
                "pattern": r"RSA_WITH_|TLS_RSA_|ECDHE_RSA_|RSA-AES|RSA-3DES",
                "languages": ["config", "conf", "ini", "yaml", "yml", "json", "xml"],
                "libraries": ["TLS"],
                "algorithm": "RSA",
                "quantum_weak": True,
                "usage": "tls_key_exchange",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 9 (Risk)",
            },
            {
                "rule_id": "CRYPTO-010",
                "name": "TLS ECDSA/ECDHE Cipher Suites (Quantum-Weak PK)",
                "pattern": r"ECDHE_ECDSA_|ECDSA_|TLS_ECDSA_|ecdsa_",
                "languages": ["config", "conf", "ini", "yaml", "yml", "json", "xml"],
                "libraries": ["TLS"],
                "algorithm": "ECDSA",
                "quantum_weak": True,
                "usage": "tls_signing",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },
            {
                "rule_id": "CRYPTO-014",
                "name": "TLS Version Configuration",
                "pattern": r"TLSv1\.0|TLSv1\.1|TLSv1\.2|TLSv1\.3|tls_version|ssl_version|MinProtocol|MaxProtocol",
                "languages": ["config", "conf", "ini", "yaml", "yml", "json", "xml", "c", "cpp", "python"],
                "libraries": ["TLS"],
                "algorithm": "TLS",
                "quantum_weak": False,
                "usage": "tls_policy",
                "severity_override": "medium",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },

            # ----------------------------
            # Embedded TLS libraries detection
            # ----------------------------
            {
                "rule_id": "CRYPTO-011",
                "name": "mbedTLS RSA/ECC",
                "pattern": r"mbedtls_(rsa|ecp|ecdsa|ecdh)_|MBEDTLS_PK_RSA|MBEDTLS_ECP_DP_",
                "languages": ["c", "cpp"],
                "libraries": ["mbedTLS"],
                "algorithm": "RSA/ECC",
                "quantum_weak": True,
                "usage": "embedded_tls",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },
            {
                "rule_id": "CRYPTO-012",
                "name": "wolfSSL RSA/ECC",
                "pattern": r"wc_RsaKeyGen|wc_ecc_make_key|wc_ecc_sign_hash|wolfSSL_CTX_set_cipher_list",
                "languages": ["c", "cpp"],
                "libraries": ["wolfSSL"],
                "algorithm": "RSA/ECC",
                "quantum_weak": True,
                "usage": "embedded_tls",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },

            # ----------------------------
            # Curve detection (ECC) – helps classify quantum-weak public key usage
            # ----------------------------
            {
                "rule_id": "CRYPTO-013",
                "name": "Elliptic Curve Usage",
                "pattern": r"P-256|P-384|P-521|secp256r1|secp384r1|secp521r1|secp256k1|prime256v1",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["OpenSSL", "mbedTLS", "wolfSSL", "cryptography"],
                "algorithm": "ECC",
                "quantum_weak": True,
                "usage": "curve_selection",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation)",
            },

            # ----------------------------
            # Certificates / key material detection
            # ----------------------------
            {
                "rule_id": "CRYPTO-015",
                "name": "Certificate / Private Key Material",
                "pattern": r"-----BEGIN\s+.*PRIVATE KEY-----|-----BEGIN\s+CERTIFICATE-----|\bX509\b|certificate\s*=",
                "languages": ["config", "conf", "pem", "key", "crt", "cert", "json", "xml"],
                "libraries": ["X.509"],
                "algorithm": "RSA/ECC",
                "quantum_weak": True,
                "usage": "identity",
                "severity_override": "high",
                "iso_21434_ref": "ISO/SAE 21434: Clause 8 (TARA), Clause 10 (Implementation)",
            },

            # ----------------------------
            # PQC detection (Post-Quantum Cryptography)
            # ----------------------------
            {
                "rule_id": "PQC-001",
                "name": "ML-KEM / Kyber Detected",
                "pattern": r"\bML[-_ ]?KEM\b|\bKyber\b|\bOQS_KEM_kyber\b|\bkem_kyber\b|liboqs|oqs_kem",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["liboqs", "OpenSSL-OQS", "PQClean"],
                "algorithm": "ML-KEM",
                "quantum_weak": False,
                "usage": "pqc_kem",
                "pqc_family": "KEM",
                "hybrid_signal": True,
                "severity_override": "info",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 12 (Operations)",
            },
            {
                "rule_id": "PQC-002",
                "name": "ML-DSA / Dilithium Detected",
                "pattern": r"\bML[-_ ]?DSA\b|\bDilithium\b|\bOQS_SIG_dilithium\b|\bsig_dilithium\b|oqs_sig",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["liboqs", "OpenSSL-OQS", "PQClean"],
                "algorithm": "ML-DSA",
                "quantum_weak": False,
                "usage": "pqc_signature",
                "pqc_family": "SIGN",
                "hybrid_signal": True,
                "severity_override": "info",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },
            {
                "rule_id": "PQC-003",
                "name": "Falcon Detected",
                "pattern": r"\bFalcon\b|\bOQS_SIG_falcon\b|\bsig_falcon\b",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["liboqs", "PQClean"],
                "algorithm": "FALCON",
                "quantum_weak": False,
                "usage": "pqc_signature",
                "pqc_family": "SIGN",
                "hybrid_signal": True,
                "severity_override": "info",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },
            {
                "rule_id": "PQC-004",
                "name": "SPHINCS+ Detected",
                "pattern": r"\bSPHINCS\+\b|\bSPHINCS\b|\bOQS_SIG_sphincs\b|\bsig_sphincs\b",
                "languages": ["c", "cpp", "python", "config", "json", "xml"],
                "libraries": ["liboqs", "PQClean"],
                "algorithm": "SPHINCS+",
                "quantum_weak": False,
                "usage": "pqc_signature",
                "pqc_family": "SIGN",
                "hybrid_signal": True,
                "severity_override": "info",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 11 (Verification)",
            },

            # ----------------------------
            # Hybrid crypto detection (signals)
            # - triggers if classic + pqc appear in same project
            # ----------------------------
            {
                "rule_id": "HYBRID-001",
                "name": "Hybrid TLS / PQC Indication",
                "pattern": r"hybrid|pqc_hybrid|kem_group|oqsprovider|OQS_PROVIDER|X25519Kyber|P256Kyber|ECDHE_.*KYBER|KYBER_.*ECDHE",
                "languages": ["config", "conf", "ini", "yaml", "yml", "json", "xml", "c", "cpp", "python"],
                "libraries": ["TLS", "OpenSSL-OQS"],
                "algorithm": "HYBRID",
                "quantum_weak": False,
                "usage": "hybrid_crypto",
                "severity_override": "info",
                "iso_21434_ref": "ISO/SAE 21434: Clause 10 (Implementation), Clause 12 (Operations)",
            },
        ]

    # ----------------------------
    # Main scan entry point
    # ----------------------------

    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        """
        Scan source code/configs for cryptographic usage.
        Returns List[ScanResult] (DB model) consistent with your pipeline.
        """
        findings: List[ScanResult] = []

        # IMPORTANT: respect configuration["source_path"]
        source_path = (
            configuration.get("source_path")
            if configuration and configuration.get("source_path")
            else project.source_path
            or "./"
        )

        source_dir = Path(source_path)
        if not source_dir.exists():
            return findings

        # Extensions by language
        language_extensions = {
            "c": [".c"],
            "cpp": [".cpp", ".cc", ".cxx", ".hpp", ".h", ".hh", ".hxx"],
            "python": [".py"],
            "config": [".conf", ".ini", ".yaml", ".yml", ".toml", ".cnf"],
            "json": [".json"],
            "xml": [".xml"],
            "pem": [".pem", ".key", ".crt", ".cert"],
            "build": [".cmake", ".gradle", ".kts"],
        }

        ext_to_lang: Dict[str, str] = {}
        for lang, exts in language_extensions.items():
            for ext in exts:
                ext_to_lang[ext] = lang

        # Precompile rule regex once (performance)
        compiled_rules = []
        for rule in self.detection_rules:
            try:
                compiled_rules.append((rule, re.compile(rule["pattern"], re.IGNORECASE | re.MULTILINE)))
            except re.error:
                # Skip invalid regex rules safely
                continue

        # Track project-level crypto posture
        saw_classic_pk = False
        saw_pqc = False
        saw_hybrid_signal = False

        for file_path in source_dir.rglob("*"):
            if not file_path.is_file():
                continue

            file_ext = file_path.suffix.lower()
            if file_ext not in ext_to_lang:
                continue

            language = ext_to_lang[file_ext]
            relative_path = str(file_path.relative_to(source_dir))

            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    lines = content.split("\n")
            except Exception:
                continue

            # Scan each rule
            for rule, pattern in compiled_rules:
                if language not in rule.get("languages", []):
                    continue

                for match in pattern.finditer(content):
                    line_num = content[:match.start()].count("\n") + 1
                    line_content = lines[line_num - 1] if 1 <= line_num <= len(lines) else ""

                    algorithm = rule.get("algorithm", "unknown")
                    usage = rule.get("usage", "unknown")
                    is_quantum_weak = bool(rule.get("quantum_weak", False))

                    # Crypto posture tracking
                    if algorithm in {"RSA", "ECDSA", "ECDH", "ECC", "RSA/ECC", "RSA/ECC"} and is_quantum_weak:
                        saw_classic_pk = True
                    if rule.get("rule_id", "").startswith("PQC-"):
                        saw_pqc = True
                    if rule.get("rule_id", "").startswith("HYBRID-") or rule.get("hybrid_signal"):
                        saw_hybrid_signal = True

                    key_size = self._extract_key_size(line_content, algorithm)
                    curve = self._extract_curve(line_content, content, line_num)

                    # Severity policy
                    severity = "critical" if is_quantum_weak else "info"
                    if rule.get("severity_override"):
                        severity = rule["severity_override"]

                    scan_result = ScanResult(
                        rule_id=rule["rule_id"],
                        rule_name=rule["name"],
                        file_path=relative_path,
                        line_number=str(line_num),
                        severity=severity,
                        message=f"{algorithm} usage detected: {rule['name']}",
                        raw_data={
                            "library": (rule.get("libraries") or ["unknown"])[0],
                            "algorithm": algorithm,
                            "key_size": key_size,
                            "curve": curve,
                            "usage": usage,
                            "evidence": line_content.strip()[:300],
                            "is_quantum_weak": is_quantum_weak,
                            "pqc_family": rule.get("pqc_family"),
                        },
                        scan_metadata={
                            "scanner": self.scanner_name,
                            "scanner_version": self.scanner_version,
                            "iso_21434_reference": rule.get("iso_21434_ref"),
                            "quantum_relevant": bool(is_quantum_weak or rule.get("rule_id", "").startswith("PQC-")),
                            "language": language,
                            "rule_category": "pqc" if rule.get("rule_id", "").startswith("PQC-") else (
                                "hybrid" if rule.get("rule_id", "").startswith("HYBRID-") else "classic"
                            ),
                        },
                    )

                    findings.append(scan_result)

        # Add project-level hybrid posture finding (virtual)
        # If you saw classic PK + PQC or explicit hybrid signals, generate a summary finding.
        if findings:
            if (saw_classic_pk and saw_pqc) or saw_hybrid_signal:
                findings.append(
                    ScanResult(
                        rule_id="HYBRID-SUMMARY",
                        rule_name="Hybrid Crypto Posture Detected (Project Level)",
                        file_path="(project)",
                        line_number="0",
                        severity="info",
                        message="Project indicates hybrid crypto posture: classic public-key + PQC coexistence and/or hybrid TLS signals.",
                        raw_data={
                            "saw_classic_public_key": saw_classic_pk,
                            "saw_pqc": saw_pqc,
                            "saw_hybrid_signal": saw_hybrid_signal,
                            "is_quantum_weak": False,
                            "algorithm": "HYBRID_POSTURE",
                            "usage": "governance",
                        },
                        scan_metadata={
                            "scanner": self.scanner_name,
                            "scanner_version": self.scanner_version,
                            "iso_21434_reference": "ISO/SAE 21434: Clause 12 (Operations), Clause 10 (Implementation)",
                            "quantum_relevant": True,
                            "rule_category": "hybrid",
                        },
                    )
                )

        return findings

    # ----------------------------
    # Extraction helpers
    # ----------------------------

    def _extract_key_size(self, line: str, algorithm: str) -> Optional[int]:
        """Extract key size from code/config line."""
        if not line:
            return None

        patterns = [
            r"key_size\s*=\s*(\d+)",
            r"keySize\s*=\s*(\d+)",
            r"rsa_bits\s*=\s*(\d+)",
            r"rsa_key_size\s*=\s*(\d+)",
            r"\b(\d{3,4})\b",
        ]

        for pat in patterns:
            m = re.search(pat, line, re.IGNORECASE)
            if not m:
                continue
            try:
                size = int(m.group(1))
            except Exception:
                continue

            if algorithm == "RSA" and size in (1024, 2048, 3072, 4096):
                return size
            if algorithm in ("ECC", "ECDSA", "ECDH") and size in (256, 384, 521):
                return size
            if algorithm == "AES" and size in (128, 192, 256):
                return size

        return None

    def _extract_curve(self, line: str, content: str, line_num: int) -> Optional[str]:
        """Extract elliptic curve name from code/config. Uses local window around match line."""
        curve_patterns = [
            r"(P-\d{3})",
            r"(secp\d+r?\d+)",
            r"(prime\d+v?\d+)",
            r"(brainpoolP\d+r?\d+)",
        ]

        # Check direct line first
        for pat in curve_patterns:
            m = re.search(pat, line, re.IGNORECASE)
            if m:
                return m.group(1)

        # Check context window around line_num
        lines = content.split("\n")
        start = max(0, line_num - 1 - 4)
        end = min(len(lines), line_num - 1 + 5)
        window = "\n".join(lines[start:end])

        for pat in curve_patterns:
            m = re.search(pat, window, re.IGNORECASE)
            if m:
                return m.group(1)

        return None

    # ----------------------------
    # Crypto-BOM
    # ----------------------------

    def generate_crypto_bom(self, findings: List[ScanResult], project_name: str) -> Dict[str, Any]:
        """Generate a Crypto-BOM JSON document from ScanResults."""
        ts = datetime.utcnow().isoformat()

        bom = {
            "bomFormat": "CryptoBOM",
            "specVersion": "1.0",
            "version": 1,
            "metadata": {
                "timestamp": ts,
                "project": {"name": project_name},
                "tools": {"name": self.scanner_name, "version": self.scanner_version},
            },
            "components": [],
            "cryptoInventory": {
                "totalFindings": len(findings),
                "quantumWeakCount": 0,
                "libraries": {},
                "algorithms": {},
                "usageContexts": {},
                "pqc": {"kem": 0, "sign": 0, "present": False},
                "hybrid": {"present": False},
            },
            "summary": {
                "hybrid_ready_count": 0,
                "pqc_ready_count": 0,
            }
        }

        libraries: Dict[str, Dict[str, int]] = {}
        algorithms: Dict[str, Dict[str, int]] = {}
        contexts: Dict[str, Dict[str, int]] = {}

        saw_pqc = False
        saw_hybrid = False

        for f in findings:
            raw = f.raw_data or {}
            lib = raw.get("library", "unknown")
            alg = raw.get("algorithm", "unknown")
            usage = raw.get("usage", "unknown")
            is_qw = bool(raw.get("is_quantum_weak", False))
            pqc_family = raw.get("pqc_family")

            if f.rule_id.startswith("PQC-"):
                saw_pqc = True
            if f.rule_id.startswith("HYBRID-") or f.rule_id == "HYBRID-SUMMARY":
                saw_hybrid = True

            # Counts
            libraries.setdefault(lib, {"count": 0, "quantumWeak": 0})
            libraries[lib]["count"] += 1
            if is_qw:
                libraries[lib]["quantumWeak"] += 1

            algorithms.setdefault(alg, {"count": 0, "quantumWeak": 0})
            algorithms[alg]["count"] += 1
            if is_qw:
                algorithms[alg]["quantumWeak"] += 1

            contexts.setdefault(usage, {"count": 0, "quantumWeak": 0})
            contexts[usage]["count"] += 1
            if is_qw:
                contexts[usage]["quantumWeak"] += 1

            if pqc_family == "KEM":
                bom["cryptoInventory"]["pqc"]["kem"] += 1
            if pqc_family == "SIGN":
                bom["cryptoInventory"]["pqc"]["sign"] += 1

            if is_qw:
                bom["cryptoInventory"]["quantumWeakCount"] += 1

            # Component entry
            bom["components"].append(
                {
                    "type": "crypto",
                    "bomRef": f"{f.rule_id}-{f.file_path}-{f.line_number}",
                    "name": alg,
                    "version": str(raw.get("key_size") or raw.get("curve") or "unknown"),
                    "properties": [
                        {"name": "library", "value": lib},
                        {"name": "file", "value": f.file_path or ""},
                        {"name": "line", "value": f.line_number or ""},
                        {"name": "usage", "value": usage},
                        {"name": "quantumWeak", "value": str(is_qw)},
                        {"name": "keySize", "value": str(raw.get("key_size") or "")},
                        {"name": "curve", "value": raw.get("curve") or ""},
                    ],
                    "evidence": raw.get("evidence") or "",
                    "metadata": f.scan_metadata or {},
                }
            )

        bom["cryptoInventory"]["libraries"] = libraries
        bom["cryptoInventory"]["algorithms"] = algorithms
        bom["cryptoInventory"]["usageContexts"] = contexts
        bom["cryptoInventory"]["pqc"]["present"] = saw_pqc
        bom["cryptoInventory"]["hybrid"]["present"] = saw_hybrid

        # Heuristic readiness summary
        bom["summary"]["pqc_ready_count"] = 1 if saw_pqc else 0
        bom["summary"]["hybrid_ready_count"] = 1 if saw_hybrid else 0

        return bom

    # Alias to match your API expectation
    def generate_crypto_bom_from_results(self, results: List[ScanResult], project_name: str) -> Dict[str, Any]:
        return self.generate_crypto_bom(results, project_name)
