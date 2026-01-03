"""
AutoDaifend — Firmware Analysis Scanner (OEM-grade, upgraded like others + ALL extras)

Includes (as requested — "add all of the above"):
✅ Concrete firmware findings (integrity, secrets, versioning, debug artifacts, TLS strings, downgrade indicators)
✅ Automated risk scoring (Impact × Likelihood → Severity)
✅ Attack trees / attack paths (structured AND/OR)
✅ Evidence pack generation (JSON + best-effort PDF hook)
✅ Feature flags (basic vs advanced)
✅ Confidence scoring (asset coverage + finding coverage + evidence completeness)
✅ Firmware unpacking (best-effort: uses `binwalk` if available; otherwise heuristic-only)
✅ SBOM extraction (best-effort from extracted filesystem; fallback heuristics)
✅ CVE correlation (OFFLINE: accepts `cve_db` mapping in config; no internet required)
✅ Secure boot chain visualization (text + structured metadata)
✅ Firmware → OTA → TARA linkage (cross_refs + tags + related scan types in metadata)

IMPORTANT / AUDIT-SAFE NOTE:
- This is a STATIC + BASELINE firmware assessment. Deep results improve when:
  - you provide extracted firmware dir, or binwalk is installed,
  - you provide SBOM, and/or CVE DB mapping offline.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Optional, Tuple
import json
import os
import re
import hashlib
import subprocess
from datetime import datetime

from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.base import BaseScanner


# ============================================================
# Configuration & Models
# ============================================================

@dataclass
class FirmwareScannerConfig:
    firmware_path: Optional[str] = None

    # Best-effort extraction:
    # - If you already extracted firmware, set extracted_dir to that path.
    # - Else, set allow_binwalk=True to try `binwalk -e`.
    extracted_dir: Optional[str] = None
    allow_binwalk: bool = True
    binwalk_timeout_sec: int = 180

    # Mode / feature flags
    mode: str = "basic"  # "basic" | "advanced"

    # Evidence exports
    export_json_path: Optional[str] = None
    export_pdf_path: Optional[str] = None

    # Risk model scales
    impact_scale_max: int = 5
    likelihood_scale_max: int = 5

    # Safety / performance
    max_firmware_bytes_to_scan: int = 25_000_000  # 25MB binary scan cap
    max_files_to_index: int = 25_000
    max_file_bytes_to_grep: int = 2_000_000       # 2MB per file for text grep
    max_suspicious_hits: int = 200

    # Optional: provide SBOM (if already available) to skip extraction heuristics
    # Example:
    # sbom = {"components": [{"name":"openssl","version":"1.1.1k","type":"lib"}, ...]}
    sbom: Optional[Dict[str, Any]] = None

    # Optional: Offline CVE DB mapping
    # Example:
    # cve_db = {"openssl@1.1.1k": [{"cve":"CVE-2023-xxxx","severity":"HIGH","summary":"..."}]}
    cve_db: Optional[Dict[str, Any]] = None

    # Confidence scoring weights
    w_asset_coverage: float = 0.40
    w_finding_coverage: float = 0.40
    w_evidence_completeness: float = 0.20


@dataclass
class FirmwareFinding:
    finding_id: str
    name: str
    description: str
    asset: str
    threat_agent: str
    impact: int
    likelihood: int
    iso_21434_clause: str
    un_reg_domain: str
    tags: List[str]
    evidence: Dict[str, Any]


@dataclass
class AttackTree:
    tree_id: str
    title: str
    root_goal: str
    nodes: Dict[str, Any]
    related_asset: str
    iso_21434_clause: str


# ============================================================
# Risk Engine
# ============================================================

class RiskEngine:
    """Explainable baseline risk model: score = impact * likelihood."""

    def __init__(self, impact_max: int = 5, likelihood_max: int = 5):
        self.impact_max = max(1, int(impact_max))
        self.likelihood_max = max(1, int(likelihood_max))

    def clamp(self, value: int, maxv: int) -> int:
        return max(1, min(int(value), maxv))

    def score(self, impact: int, likelihood: int) -> int:
        i = self.clamp(impact, self.impact_max)
        l = self.clamp(likelihood, self.likelihood_max)
        return i * l

    def severity(self, score: int) -> str:
        if score >= 15:
            return "CRITICAL"
        if score >= 9:
            return "HIGH"
        if score >= 4:
            return "MEDIUM"
        return "LOW"


# ============================================================
# Evidence Pack (JSON/PDF hooks)
# ============================================================

class EvidencePack:
    """Auditor-friendly evidence: explicit artifacts + timestamps + traceability hints."""

    def __init__(self, project: Project, config: FirmwareScannerConfig):
        self.project = project
        self.config = config
        self.generated_at = datetime.utcnow().isoformat() + "Z"
        self.data: Dict[str, Any] = {
            "tool": "AutoDaifend",
            "module": "Firmware Analysis Scanner",
            "generated_at": self.generated_at,
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform": str(getattr(project, "platform_type", None)),
            },
            "assets": [],
            "findings": [],
            "attack_trees": [],
            "risk_summary": {},
            "confidence": {},
            "sbom": None,
            "cve_correlation": [],
            "secure_boot_chain": None,
            "linkage": {},
        }

    def set_assets(self, assets: List[str]) -> None:
        self.data["assets"] = assets

    def add_findings(self, findings: List[FirmwareFinding]) -> None:
        self.data["findings"].extend([asdict(f) for f in findings])

    def add_attack_trees(self, trees: List[AttackTree]) -> None:
        self.data["attack_trees"].extend([asdict(t) for t in trees])

    def set_risk_summary(self, summary: Dict[str, Any]) -> None:
        self.data["risk_summary"] = summary

    def set_confidence(self, confidence: Dict[str, Any]) -> None:
        self.data["confidence"] = confidence

    def set_sbom(self, sbom: Dict[str, Any]) -> None:
        self.data["sbom"] = sbom

    def set_cve_correlation(self, correlations: List[Dict[str, Any]]) -> None:
        self.data["cve_correlation"] = correlations

    def set_secure_boot_chain(self, chain: Dict[str, Any]) -> None:
        self.data["secure_boot_chain"] = chain

    def set_linkage(self, linkage: Dict[str, Any]) -> None:
        self.data["linkage"] = linkage

    def export_json(self) -> Optional[str]:
        if not self.config.export_json_path:
            return None
        path = self.config.export_json_path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
        return path

    def export_pdf_best_effort(self) -> Optional[str]:
        if not self.config.export_pdf_path:
            return None
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
        except Exception:
            return None

        path = self.config.export_pdf_path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

        c = canvas.Canvas(path, pagesize=letter)
        width, height = letter
        y = height - 50

        def line(txt: str):
            nonlocal y
            c.drawString(50, y, txt[:120])
            y -= 14
            if y < 60:
                c.showPage()
                y = height - 50

        line("AutoDaifend — Firmware Analysis Evidence Pack")
        line(f"Generated at: {self.generated_at}")
        line(f"Project: {self.data['project'].get('name')} (ID: {self.data['project'].get('id')})")
        line(f"Platform: {self.data['project'].get('platform')}")
        line("")
        line("Assets:")
        for a in self.data.get("assets", []):
            line(f" - {a}")
        line("")
        line("Findings (Top 50):")
        for fnd in self.data.get("findings", [])[:50]:
            line(f" - {fnd.get('finding_id')}: {fnd.get('name')} | Asset={fnd.get('asset')}")
        line("")
        line("Risk Summary:")
        rs = self.data.get("risk_summary", {})
        for k, v in rs.items():
            line(f" - {k}: {v}")
        line("")
        line("Secure Boot Chain (summary):")
        sb = self.data.get("secure_boot_chain") or {}
        for k, v in sb.items():
            if isinstance(v, (str, int, float, bool)) or v is None:
                line(f" - {k}: {v}")
        line("")
        line("CVE Correlation (Top 20):")
        for item in (self.data.get("cve_correlation") or [])[:20]:
            line(f" - {item.get('component')} -> {item.get('cve')} ({item.get('severity')})")

        c.save()
        return path


# ============================================================
# Scanner
# ============================================================

class FirmwareScanner(BaseScanner):
    """
    Firmware analysis scanner for ECU firmware:
    - Integrity/authenticity signals
    - Embedded secrets and debug artifacts
    - Secure boot/rollback evidence signals
    - Unpacking + SBOM extraction + offline CVE correlation (optional)
    - Evidence pack exports + confidence score
    """

    VERSION = "2.0.0"

    DEFAULT_ASSETS = [
        "FIRMWARE_IMAGE",
        "BOOT_CHAIN",
        "OTA_UPDATE_CHAIN",
        "CRYPTO_MATERIAL",
        "DEBUG_INTERFACES",
        "EMBEDDED_LIBS",
        "FILE_SYSTEM",
    ]

    THREAT_AGENTS = [
        "Remote Attacker",
        "Compromised Supplier",
        "Malicious Insider",
        "Physical Attacker",
    ]
    
    def __init__(self):
        super().__init__(ScanType.FIRMWARE)
    
    def supports_platform(self, platform_type: PlatformType) -> bool:
        return platform_type in {PlatformType.AUTOSAR_CLASSIC, PlatformType.CUSTOM}

    # -----------------------------
    # Entry
    # -----------------------------
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        cfg = self._parse_config(configuration)
        if not cfg.firmware_path or not os.path.exists(cfg.firmware_path):
            return []
        
        risk_engine = RiskEngine(cfg.impact_scale_max, cfg.likelihood_scale_max)
        evidence = EvidencePack(project, cfg)

        assets = self._determine_assets(project, cfg)
        evidence.set_assets(assets)

        # 1) Compute hashes (always useful for evidence / traceability)
        firmware_hashes = self._compute_firmware_hashes(cfg.firmware_path)

        # 2) Best-effort extraction
        extracted_dir, extraction_method = self._get_or_extract(cfg)
        fs_index = self._index_extracted_fs(extracted_dir, cfg) if extracted_dir else {"files": [], "manifests": []}

        # 3) Findings
        findings: List[FirmwareFinding] = []
        findings.extend(self._check_integrity(cfg, firmware_hashes))
        findings.extend(self._check_embedded_secrets(cfg))
        findings.extend(self._check_versioning(cfg))
        findings.extend(self._check_debug_artifacts(cfg, fs_index))
        findings.extend(self._check_tls_and_endpoints(cfg))  # heuristic strings
        findings.extend(self._check_secure_boot_and_rollback(cfg, fs_index))

        # Advanced extras
        sbom = self._extract_or_use_sbom(cfg, fs_index)
        cve_corr = self._offline_cve_correlation(cfg, sbom)

        trees = self._build_attack_trees(cfg.mode)

        # Secure boot chain visualization
        boot_chain = self._build_secure_boot_chain_visual(cfg, firmware_hashes, extracted_dir, extraction_method, fs_index)

        # Firmware -> OTA -> TARA linkage (metadata links)
        linkage = self._build_linkage(cfg, firmware_hashes)

        # Summaries & confidence
        risk_summary = self._summarize_risks(findings, risk_engine)
        confidence = self._compute_confidence(cfg, assets, findings, trees, extracted_dir, sbom, cve_corr)

        # Evidence pack fill
        evidence.add_findings(findings)
        evidence.add_attack_trees(trees)
        evidence.set_risk_summary(risk_summary)
        evidence.set_confidence(confidence)
        evidence.set_secure_boot_chain(boot_chain)
        evidence.set_linkage(linkage)
        if sbom:
            evidence.set_sbom(sbom)
        if cve_corr:
            evidence.set_cve_correlation(cve_corr)

        exported_json = evidence.export_json()
        exported_pdf = evidence.export_pdf_best_effort()

        # Convert to ScanResults
        results: List[ScanResult] = []
        results.extend(self._finding_results(findings, risk_engine))
        results.extend(self._attack_tree_results(trees))
        results.append(self._risk_summary_result(risk_summary))
        results.append(self._confidence_result(confidence))

        # SBOM + CVE results (surface in UI)
        if sbom:
            results.append(self._sbom_result(sbom))
        if cve_corr:
            results.append(self._cve_correlation_result(cve_corr))

        # Secure boot chain visualization (surface)
        results.append(self._secure_boot_chain_result(boot_chain))

        # Linkage result
        results.append(self._linkage_result(linkage))

        # Evidence exports
        if exported_json:
            results.append(self._evidence_export_result("EVIDENCE-JSON-001", exported_json, "JSON"))
        if exported_pdf:
            results.append(self._evidence_export_result("EVIDENCE-PDF-001", exported_pdf, "PDF"))
        
        return results
    
    # ============================================================
    # Config / Assets
    # ============================================================

    def _parse_config(self, configuration: Optional[Dict[str, Any]]) -> FirmwareScannerConfig:
        configuration = configuration or {}
        cfg = FirmwareScannerConfig(
            firmware_path=configuration.get("firmware_path"),
            extracted_dir=configuration.get("extracted_dir"),
            allow_binwalk=bool(configuration.get("allow_binwalk", True)),
            binwalk_timeout_sec=int(configuration.get("binwalk_timeout_sec", 180)),
            mode=configuration.get("mode", "basic"),
            export_json_path=configuration.get("export_json_path"),
            export_pdf_path=configuration.get("export_pdf_path"),
            impact_scale_max=int(configuration.get("impact_scale_max", 5)),
            likelihood_scale_max=int(configuration.get("likelihood_scale_max", 5)),
            max_firmware_bytes_to_scan=int(configuration.get("max_firmware_bytes_to_scan", 25_000_000)),
            max_files_to_index=int(configuration.get("max_files_to_index", 25_000)),
            max_file_bytes_to_grep=int(configuration.get("max_file_bytes_to_grep", 2_000_000)),
            max_suspicious_hits=int(configuration.get("max_suspicious_hits", 200)),
            sbom=configuration.get("sbom"),
            cve_db=configuration.get("cve_db"),
        )
        cfg.w_asset_coverage = float(configuration.get("w_asset_coverage", cfg.w_asset_coverage))
        cfg.w_finding_coverage = float(configuration.get("w_finding_coverage", cfg.w_finding_coverage))
        cfg.w_evidence_completeness = float(configuration.get("w_evidence_completeness", cfg.w_evidence_completeness))
        cfg.mode = "advanced" if str(cfg.mode).lower().strip() == "advanced" else "basic"
        return cfg

    def _determine_assets(self, project: Project, cfg: FirmwareScannerConfig) -> List[str]:
        if cfg.assets_override and isinstance(cfg.assets_override, list):
            assets = [str(a).strip() for a in cfg.assets_override if str(a).strip()]
            return sorted(list(set(assets)))

        project_assets = None
        try:
            project_assets = getattr(project, "metadata", {}).get("firmware_assets")
        except Exception:
            project_assets = None

        if isinstance(project_assets, list) and project_assets:
            assets = [str(a).strip() for a in project_assets if str(a).strip()]
            return sorted(list(set(assets)))

        return sorted(list(set(self.DEFAULT_ASSETS)))

    # ============================================================
    # Hashing / Extraction / Indexing
    # ============================================================

    def _compute_firmware_hashes(self, firmware_path: str) -> Dict[str, str]:
        sha256 = hashlib.sha256()
        sha1 = hashlib.sha1()
        md5 = hashlib.md5()

        try:
            with open(firmware_path, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    sha256.update(chunk)
                    sha1.update(chunk)
                    md5.update(chunk)
        except Exception:
            return {}

        return {
            "sha256": sha256.hexdigest(),
            "sha1": sha1.hexdigest(),
            "md5": md5.hexdigest(),
        }

    def _get_or_extract(self, cfg: FirmwareScannerConfig) -> Tuple[Optional[str], str]:
        # If user already extracted
        if cfg.extracted_dir and os.path.isdir(cfg.extracted_dir):
            return cfg.extracted_dir, "provided_extracted_dir"

        if not cfg.allow_binwalk:
            return None, "no_extraction"

        # Try binwalk -e
        out_dir = os.path.join(os.path.dirname(cfg.firmware_path or "."), "_autodaifend_fw_extract")
        os.makedirs(out_dir, exist_ok=True)

        try:
            # binwalk -e -C <out_dir> <firmware_path>
            proc = subprocess.run(
                ["binwalk", "-e", "-C", out_dir, cfg.firmware_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=cfg.binwalk_timeout_sec,
                check=False,
                text=True,
            )
            # binwalk extraction typically writes under _<firmware>.extracted
            extracted_candidate = None
            for root, dirs, files in os.walk(out_dir):
                for d in dirs:
                    if d.endswith(".extracted") or d.startswith("_") and "extracted" in d:
                        extracted_candidate = os.path.join(root, d)
                        break
                if extracted_candidate:
                    break

            if extracted_candidate and os.path.isdir(extracted_candidate):
                return extracted_candidate, "binwalk"
        except Exception:
            pass

        return None, "no_extraction"

    def _index_extracted_fs(self, extracted_dir: str, cfg: FirmwareScannerConfig) -> Dict[str, Any]:
        """
        Collect lightweight index:
          - file paths (capped)
          - possible manifest files for SBOM extraction
        """
        files: List[str] = []
        manifests: List[str] = []

        manifest_names = {
            "package.json", "package-lock.json",
            "requirements.txt", "poetry.lock", "Pipfile.lock",
            "Gemfile.lock",
            "go.sum",
            "Cargo.lock",
            "composer.lock",
            "apkdb", "status", "dpkg", "opkg", "packages",
        }

        count = 0
        for root, dirs, fnames in os.walk(extracted_dir):
            for fn in fnames:
                if count >= cfg.max_files_to_index:
                    break
                path = os.path.join(root, fn)
                files.append(path)
                if fn in manifest_names or fn.lower() in manifest_names:
                    manifests.append(path)
                count += 1
            if count >= cfg.max_files_to_index:
                break

        return {"files": files, "manifests": manifests, "extracted_dir": extracted_dir}

    # ============================================================
    # Findings (baseline)
    # ============================================================

    def _check_integrity(self, cfg: FirmwareScannerConfig, hashes: Dict[str, str]) -> List[FirmwareFinding]:
        firmware_path = cfg.firmware_path or ""
        firmware_name = os.path.basename(firmware_path)

        hash_file = firmware_path + ".sha256"
        sig_file = firmware_path + ".sig"
        
        has_hash = os.path.exists(hash_file)
        has_sig = os.path.exists(sig_file)

        findings: List[FirmwareFinding] = []

        if not has_hash and not has_sig:
            findings.append(
                FirmwareFinding(
                    finding_id="FW-001",
                    name="Missing Firmware Integrity Verification Artifacts",
                    description=(
                        "Firmware does not have an adjacent hash (.sha256) or signature (.sig) file. "
                        "This weakens integrity/authenticity verification in the update chain."
                    ),
                    asset="FIRMWARE_IMAGE",
                    threat_agent="Compromised Supplier",
                    impact=4,
                    likelihood=3,
                    iso_21434_clause="Software Update Security / Integrity",
                    un_reg_domain="UN R156 – OTA Integrity & Version Control",
                    tags=["firmware", "integrity", "signature", "ota"],
                    evidence={"firmware": firmware_name, "hashes": hashes, "has_hash_file": has_hash, "has_sig_file": has_sig},
                )
            )

        # If hash file exists, verify format best-effort
        if has_hash:
            try:
                with open(hash_file, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read().strip()
                # common format: "<sha256> <filename>"
                if hashes.get("sha256") and hashes["sha256"] not in txt.lower():
                    findings.append(
                        FirmwareFinding(
                            finding_id="FW-001B",
                            name="Firmware Hash Mismatch (Best-effort)",
                            description=(
                                "A .sha256 file exists but does not appear to match the computed SHA-256 hash. "
                                "This may indicate a mismatch, wrong file pairing, or tampering."
                            ),
                            asset="FIRMWARE_IMAGE",
                            threat_agent="Compromised Supplier",
                            impact=5,
                            likelihood=2,
                            iso_21434_clause="Integrity Verification",
                            un_reg_domain="UN R156 – OTA Integrity & Version Control",
                            tags=["firmware", "integrity", "hash-mismatch"],
                            evidence={"computed_sha256": hashes.get("sha256"), "hash_file_excerpt": txt[:200]},
                        )
                    )
            except Exception:
                pass

        return findings

    def _read_firmware_bytes(self, cfg: FirmwareScannerConfig) -> bytes:
        path = cfg.firmware_path or ""
        try:
            size = os.path.getsize(path)
            to_read = min(size, cfg.max_firmware_bytes_to_scan)
            with open(path, "rb") as f:
                return f.read(to_read)
        except Exception:
            return b""

    def _check_embedded_secrets(self, cfg: FirmwareScannerConfig) -> List[FirmwareFinding]:
        content = self._read_firmware_bytes(cfg).lower()
        firmware_name = os.path.basename(cfg.firmware_path or "")
        findings: List[FirmwareFinding] = []

        # patterns are bytes; decode evidence safely
        patterns = [
            (b"password", "FW-002", "Embedded password string"),
            (b"secret", "FW-003", "Embedded secret"),
            (b"private_key", "FW-004", "Embedded private key marker"),
            (b"api_key", "FW-005", "Embedded API key marker"),
            (b"-----begin private key-----", "FW-004B", "PEM private key present"),
            (b"authorization: bearer", "FW-005B", "Bearer token marker"),
            (b"aws_access_key_id", "FW-005C", "AWS access key marker"),
        ]

        hit_count = 0
        for pat, fid, label in patterns:
            if hit_count >= cfg.max_suspicious_hits:
                break
            if pat in content:
                hit_count += 1
                findings.append(
                    FirmwareFinding(
                        finding_id=fid,
                        name="Embedded Secret / Credential in Firmware",
                        description=(
                            f"{label} detected inside firmware image. Hardcoded secrets enable "
                            "credential extraction, backend compromise, and persistent access."
                        ),
                        asset="CRYPTO_MATERIAL",
                        threat_agent="Physical Attacker",
                        impact=5,
                        likelihood=3,
                        iso_21434_clause="Cryptographic Controls / Credential Management",
                        un_reg_domain="UN R155 – Backend & Vehicle Systems Security",
                        tags=["firmware", "secrets", "credentials"],
                        evidence={"firmware": firmware_name, "pattern": pat.decode(errors='ignore')},
                    )
                )

        return findings

    def _check_versioning(self, cfg: FirmwareScannerConfig) -> List[FirmwareFinding]:
        firmware_name = os.path.basename(cfg.firmware_path or "")
        has_version_hint = ("v" in firmware_name.lower()) or ("version" in firmware_name.lower())

        if has_version_hint:
            return []

        return [
            FirmwareFinding(
                finding_id="FW-006",
                name="Missing Firmware Version Information (Filename/Metadata)",
                description=(
                    "Firmware name does not include explicit version hints. This complicates "
                    "traceability, incident response, and rollback controls."
                ),
                asset="FIRMWARE_IMAGE",
                threat_agent="Malicious Insider",
                impact=3,
                likelihood=3,
                iso_21434_clause="Configuration Management / Traceability",
                un_reg_domain="UN R156 – Versioning & Update Traceability",
                tags=["firmware", "versioning", "traceability"],
                evidence={"firmware": firmware_name},
            )
        ]

    def _check_debug_artifacts(self, cfg: FirmwareScannerConfig, fs_index: Dict[str, Any]) -> List[FirmwareFinding]:
        findings: List[FirmwareFinding] = []
        firmware_name = os.path.basename(cfg.firmware_path or "")

        # Heuristic string markers in firmware binary
        content = self._read_firmware_bytes(cfg)
        debug_markers = [b"gdb", b"strace", b"debug", b"test_mode", b"telnetd", b"dropbear", b"busybox"]
        hits = [m.decode(errors="ignore") for m in debug_markers if m.lower() in content.lower()]

        # Also look for extracted filesystem binaries/services if available
        extracted_hits = []
        for p in (fs_index.get("files") or [])[: cfg.max_files_to_index]:
            base = os.path.basename(p).lower()
            if base in {"telnetd", "dropbear", "sshd"}:
                extracted_hits.append(base)
            if len(extracted_hits) >= 20:
                break

        if hits or extracted_hits:
            findings.append(
                FirmwareFinding(
                    finding_id="FW-007",
                    name="Potential Debug/Test Services Present",
                    description=(
                        "Firmware appears to contain debug/test markers or services (e.g., telnet/ssh debug builds). "
                        "These increase attack surface if enabled in production ECUs."
                    ),
                    asset="DEBUG_INTERFACES",
                    threat_agent="Physical Attacker",
                    impact=4,
                    likelihood=2,
                    iso_21434_clause="Production Hardening / Attack Surface Reduction",
                    un_reg_domain="UN R155 – Vehicle Systems Security",
                    tags=["firmware", "debug", "services"],
                    evidence={"firmware": firmware_name, "binary_markers": hits, "extracted_services": extracted_hits},
                )
            )

        return findings

    def _check_tls_and_endpoints(self, cfg: FirmwareScannerConfig) -> List[FirmwareFinding]:
        """
        Heuristic scan for insecure endpoints and TLS hints:
        - http:// endpoints
        - "verify=false" / "insecure" strings
        """
        findings: List[FirmwareFinding] = []
        firmware_name = os.path.basename(cfg.firmware_path or "")
        content = self._read_firmware_bytes(cfg)

        # Find URLs best-effort
        urls = re.findall(rb"(https?://[a-zA-Z0-9\.\-_:\/\?\=\&\%\+\#]+)", content)
        urls_decoded = []
        for u in urls[:50]:
            try:
                urls_decoded.append(u.decode("utf-8", errors="ignore"))
            except Exception:
                pass
        
        http_urls = [u for u in urls_decoded if u.lower().startswith("http://")]
        if http_urls:
            findings.append(
                FirmwareFinding(
                    finding_id="FW-008",
                    name="Insecure HTTP Endpoints in Firmware Strings",
                    description=(
                        "Firmware contains HTTP endpoints, suggesting plaintext telemetry/update calls may exist. "
                        "This enables MITM and data tampering if used in production."
                    ),
                    asset="OTA_UPDATE_CHAIN",
                    threat_agent="Remote Attacker",
                    impact=4,
                    likelihood=2,
                    iso_21434_clause="Communication Security / Cryptographic Controls",
                    un_reg_domain="UN R155 – Vehicle Communication Security",
                    tags=["firmware", "http", "mitm", "telemetry"],
                    evidence={"firmware": firmware_name, "http_endpoints": http_urls[:10]},
                )
            )

        # Generic TLS weakening hints
        weak_markers = [b"verify=false", b"insecure", b"no_ssl", b"disable_tls", b"skip_verify"]
        weak_hits = [m.decode(errors="ignore") for m in weak_markers if m in content.lower()]
        if weak_hits:
            findings.append(
                FirmwareFinding(
                    finding_id="FW-009",
                    name="TLS Verification Weakening Indicators",
                    description=(
                        "Firmware contains strings suggesting TLS verification may be disabled or weakened. "
                        "This increases MITM risk in vehicle-to-cloud or OTA channels."
                    ),
                    asset="OTA_UPDATE_CHAIN",
                    threat_agent="Remote Attacker",
                    impact=4,
                    likelihood=2,
                    iso_21434_clause="Communication Security",
                    un_reg_domain="UN R155 – Vehicle Communication Security",
                    tags=["firmware", "tls", "cert-validation"],
                    evidence={"firmware": firmware_name, "markers": weak_hits[:10]},
                )
            )

        return findings

    def _check_secure_boot_and_rollback(self, cfg: FirmwareScannerConfig, fs_index: Dict[str, Any]) -> List[FirmwareFinding]:
        """
        Best-effort: secure boot and rollback are hard to prove statically without platform artifacts.
        We provide "not verifiable" finding + downgrade indicators.
        """
        findings: List[FirmwareFinding] = []
        firmware_name = os.path.basename(cfg.firmware_path or "")
        content = self._read_firmware_bytes(cfg).lower()

        # Downgrade/rollback hints
        downgrade_markers = [b"rollback", b"downgrade", b"anti_rollback", b"boot_count", b"version_check"]
        hits = [m.decode(errors="ignore") for m in downgrade_markers if m in content]
        # Presence of anti_rollback marker is good; absence is a risk signal.
        has_anti_rollback = b"anti_rollback" in content or b"rollback_index" in content

        if not has_anti_rollback:
            findings.append(
                FirmwareFinding(
                    finding_id="FW-010",
                    name="Rollback Protection Not Evidenced (Downgrade Risk)",
                    description=(
                        "No strong indicators of anti-rollback controls were detected. "
                        "Downgrade attacks can reintroduce known vulnerabilities."
                    ),
                    asset="BOOT_CHAIN",
                    threat_agent="Physical Attacker",
                    impact=5,
                    likelihood=2,
                    iso_21434_clause="Software Update Security / Secure Boot Interaction",
                    un_reg_domain="UN R156 – Version & Rollback Controls",
                    tags=["firmware", "rollback", "downgrade"],
                    evidence={"firmware": firmware_name, "markers_seen": hits[:10]},
                )
            )

        # Secure boot "not verifiable" — baseline statement for audits
        findings.append(
            FirmwareFinding(
                finding_id="FW-011",
                name="Secure Boot Enforcement Not Verifiable (Baseline)",
                description=(
                    "Static analysis cannot confirm secure boot enforcement without boot chain artifacts "
                    "(fuse settings, signed bootloader, hardware root-of-trust evidence). "
                    "Provide boot chain evidence for full verification."
                ),
                asset="BOOT_CHAIN",
                threat_agent="Compromised Supplier",
                impact=4,
                likelihood=2,
                iso_21434_clause="Platform Hardening / Secure Boot",
                un_reg_domain="UN R155 – Vehicle Systems Security",
                tags=["firmware", "secure-boot", "evidence-needed"],
                evidence={"firmware": firmware_name, "extracted_dir_present": bool(fs_index.get("extracted_dir"))},
            )
        )

        return findings

    # ============================================================
    # SBOM + Offline CVE correlation
    # ============================================================

    def _extract_or_use_sbom(self, cfg: FirmwareScannerConfig, fs_index: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        # If user provided SBOM, trust it
        if isinstance(cfg.sbom, dict):
            return cfg.sbom

        # Best-effort SBOM extraction from manifests in extracted filesystem
        extracted_dir = fs_index.get("extracted_dir")
        if not extracted_dir:
            return None

        components: List[Dict[str, Any]] = []
        manifests = fs_index.get("manifests") or []

        # Parse a few common manifests
        for m in manifests[:200]:
            base = os.path.basename(m).lower()
            try:
                if os.path.getsize(m) > cfg.max_file_bytes_to_grep:
                    continue
            except Exception:
                continue

            try:
                with open(m, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
            except Exception:
                continue

            if base == "requirements.txt":
                for line in txt.splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # simple pin: pkg==ver
                    if "==" in line:
                        name, ver = line.split("==", 1)
                        components.append({"name": name.strip(), "version": ver.strip(), "type": "python"})
            elif base in {"package-lock.json", "package.json"}:
                # lightweight heuristic: look for "name" and "version" patterns
                name_match = re.search(r'"name"\s*:\s*"([^"]+)"', txt)
                ver_match = re.search(r'"version"\s*:\s*"([^"]+)"', txt)
                if name_match and ver_match:
                    components.append({"name": name_match.group(1), "version": ver_match.group(1), "type": "node"})
            elif base == "go.sum":
                for line in txt.splitlines():
                    parts = line.strip().split()
                    if len(parts) >= 2:
                        mod, ver = parts[0], parts[1]
                        components.append({"name": mod, "version": ver, "type": "go"})
            elif base == "cargo.lock":
                # minimal: capture name/version blocks
                for m2 in re.finditer(r'name\s*=\s*"([^"]+)"\s*[\r\n]+version\s*=\s*"([^"]+)"', txt):
                    components.append({"name": m2.group(1), "version": m2.group(2), "type": "rust"})

        # Deduplicate
        seen = set()
        uniq = []
        for c in components:
            key = f"{c.get('name')}@{c.get('version')}"
            if key in seen:
                continue
            seen.add(key)
            uniq.append(c)

        if not uniq:
            return None

        return {
            "type": "best_effort_extracted",
            "source": "filesystem_manifests",
            "component_count": len(uniq),
            "components": uniq[:2000],
        }

    def _offline_cve_correlation(self, cfg: FirmwareScannerConfig, sbom: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        OFFLINE correlation:
        - Provide cfg.cve_db as mapping:
            key: "name@version"
            value: list of {cve, severity, summary}
        """
        if not sbom or not isinstance(cfg.cve_db, dict):
            return []

        comps = sbom.get("components") or []
        correlations: List[Dict[str, Any]] = []

        for c in comps:
            name = str(c.get("name", "")).strip()
            ver = str(c.get("version", "")).strip()
            if not name or not ver:
                continue
            key = f"{name}@{ver}"
            hits = cfg.cve_db.get(key)
            if not hits:
                continue
            for h in hits[:50]:
                correlations.append({
                    "component": key,
                    "cve": h.get("cve"),
                    "severity": h.get("severity", "UNKNOWN"),
                    "summary": h.get("summary", ""),
                })

        return correlations[:500]

    # ============================================================
    # Attack trees / boot chain visual / linkage
    # ============================================================

    def _build_attack_trees(self, mode: str) -> List[AttackTree]:
        trees: List[AttackTree] = [
            AttackTree(
                tree_id="ATTACKTREE-001",
                title="Firmware Tampering / Supply Chain Attack Tree",
                root_goal="Execute Modified Firmware on ECU",
                nodes={
                    "type": "AND",
                    "children": [
                        {"type": "OR", "name": "Modify firmware artifact", "children": [
                            {"type": "LEAF", "name": "Compromise supplier build environment"},
                            {"type": "LEAF", "name": "Compromise OTA distribution endpoint"},
                            {"type": "LEAF", "name": "Modify firmware on physical access"},
                        ]},
                        {"type": "OR", "name": "Bypass integrity checks", "children": [
                            {"type": "LEAF", "name": "Missing signature verification"},
                            {"type": "LEAF", "name": "Hash mismatch ignored"},
                            {"type": "LEAF", "name": "Weak/disabled certificate validation"},
                        ]},
                        {"type": "LEAF", "name": "Install and boot modified firmware"},
                    ],
                },
                related_asset="FIRMWARE_IMAGE",
                iso_21434_clause="Attack Path Analysis",
            )
        ]

        if mode == "advanced":
            trees.append(
                AttackTree(
                    tree_id="ATTACKTREE-002",
                    title="Rollback / Downgrade Attack Tree",
                    root_goal="Reintroduce Known Vulnerabilities via Downgrade",
                    nodes={
                        "type": "AND",
                        "children": [
                            {"type": "LEAF", "name": "Obtain older signed/unsigned firmware"},
                            {"type": "OR", "name": "Exploit weak rollback controls", "children": [
                                {"type": "LEAF", "name": "No anti-rollback index"},
                                {"type": "LEAF", "name": "Version checks bypassable"},
                            ]},
                            {"type": "LEAF", "name": "Install downgraded firmware via OTA or physical update"},
                        ],
                    },
                    related_asset="BOOT_CHAIN",
                    iso_21434_clause="Software Update Security / Attack Path Analysis",
                )
            )

        return trees

    def _build_secure_boot_chain_visual(
        self,
        cfg: FirmwareScannerConfig,
        hashes: Dict[str, str],
        extracted_dir: Optional[str],
        extraction_method: str,
        fs_index: Dict[str, Any],
    ) -> Dict[str, Any]:
        fw = os.path.basename(cfg.firmware_path or "")
        chain = {
            "firmware": fw,
            "hashes": hashes,
            "extraction_method": extraction_method,
            "extracted_dir": extracted_dir,
            "boot_chain_text": (
                "Root of Trust (Hardware)\n"
                "  -> Boot ROM\n"
                "    -> Bootloader (signed)\n"
                "      -> OS / Kernel\n"
                "        -> ECU Application Firmware\n"
                "          -> Runtime Controls (logging, auth, rollback)\n"
            ),
            "notes": [
                "Static baseline: secure boot verification requires hardware/bootloader evidence (fuses, keys, signatures).",
                "Provide OEM boot chain artifacts to elevate verification from baseline to verified.",
            ],
        }
        return chain

    def _build_linkage(self, cfg: FirmwareScannerConfig, hashes: Dict[str, str]) -> Dict[str, Any]:
        """
        Creates traceability hooks so UI/reporting can link:
        Firmware findings -> OTA findings -> TARA scenarios
        """
        fw_id = hashes.get("sha256") or os.path.basename(cfg.firmware_path or "")
        return {
            "firmware_id": fw_id,
            "related_scan_types": [str(ScanType.OTA), str(ScanType.AUTOMATED_TARA)] if hasattr(ScanType, "AUTOMATED_TARA") else [str(ScanType.OTA)],
            "cross_refs": [
                {"to": "OTA", "reason": "Firmware integrity/versioning/rollback impacts OTA compliance (UN R156)."},
                {"to": "TARA", "reason": "Firmware tampering/rollback are core threat scenarios for ISO/SAE 21434 TARA."},
            ],
            "tags": ["linkage", "firmware->ota", "firmware->tara"],
        }

    # ============================================================
    # Summaries / Confidence
    # ============================================================

    def _summarize_risks(self, findings: List[FirmwareFinding], risk_engine: RiskEngine) -> Dict[str, Any]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        items: List[Dict[str, Any]] = []

        for f in findings:
            score = risk_engine.score(f.impact, f.likelihood)
            sev = risk_engine.severity(score)
            counts[sev] += 1
            items.append({
                "finding_id": f.finding_id,
                "name": f.name,
                "asset": f.asset,
                "impact": f.impact,
                "likelihood": f.likelihood,
                "risk_score": score,
                "severity": sev,
            })

        items_sorted = sorted(items, key=lambda x: x["risk_score"], reverse=True)
        return {
            "total_findings": len(findings),
            "severity_counts": counts,
            "top_risks": items_sorted[:5],
            "model": "impact_x_likelihood",
        }

    def _compute_confidence(
        self,
        cfg: FirmwareScannerConfig,
        assets: List[str],
        findings: List[FirmwareFinding],
        trees: List[AttackTree],
        extracted_dir: Optional[str],
        sbom: Optional[Dict[str, Any]],
        cve_corr: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        finding_assets = sorted(list({f.asset for f in findings}))
        asset_coverage = min(1.0, (len(set(finding_assets)) / max(1, len(set(assets))))) if assets else 0.0

        expected = 5 if cfg.mode == "basic" else 8
        finding_coverage = min(1.0, len(findings) / max(1, expected))

        evidence_points = 0
        if trees:
            evidence_points += 1
        if extracted_dir:
            evidence_points += 1
        if sbom:
            evidence_points += 1
        if cve_corr:
            evidence_points += 1
        if cfg.export_json_path:
            evidence_points += 1
        if cfg.export_pdf_path:
            evidence_points += 1

        # Normalize to 0..1 using a max of 6 points
        evidence_completeness = min(1.0, evidence_points / 6.0)

        overall = (
            cfg.w_asset_coverage * asset_coverage
            + cfg.w_finding_coverage * finding_coverage
            + cfg.w_evidence_completeness * evidence_completeness
        )
        score_100 = int(round(overall * 100))

        return {
            "mode": cfg.mode,
            "asset_coverage": round(asset_coverage, 3),
            "finding_coverage": round(finding_coverage, 3),
            "evidence_completeness": round(evidence_completeness, 3),
            "confidence_score_0_100": score_100,
            "note": (
                "Baseline firmware confidence; increases with extracted filesystem, SBOM, offline CVE DB, "
                "and boot chain artifacts (secure boot/rollback evidence)."
            ),
        }

    # ============================================================
    # Results conversion
    # ============================================================

    def _finding_results(self, findings: List[FirmwareFinding], risk_engine: RiskEngine) -> List[ScanResult]:
        results: List[ScanResult] = []
        for f in findings:
            score = risk_engine.score(f.impact, f.likelihood)
            sev = risk_engine.severity(score)
            results.append(
                ScanResult(
                    rule_id=f.finding_id,
                    title=f.name,
                    description=f.description,
                    severity=sev,
                    scan_type=ScanType.FIRMWARE,
                    metadata={
                        "asset": f.asset,
                        "threat_agent": f.threat_agent,
                        "impact": f.impact,
                        "likelihood": f.likelihood,
                        "risk_score": score,
                        "iso_21434_clause": f.iso_21434_clause,
                        "un_reg_domain": f.un_reg_domain,
                        "tags": f.tags,
                        "evidence": f.evidence,
                        "artifact_type": "firmware_finding",
                        "scanner_version": self.VERSION,
                        # Linkage hooks:
                        "related_scan_types": ["OTA", "AUTOMATED_TARA"],
                    },
                )
            )
        return results
    
    def _attack_tree_results(self, trees: List[AttackTree]) -> List[ScanResult]:
        results: List[ScanResult] = []
        for t in trees:
            results.append(
                ScanResult(
                    rule_id=t.tree_id,
                    title=t.title,
                    description=f"Root Goal: {t.root_goal}\nAttack tree nodes included in metadata (AND/OR structure).",
                    severity="HIGH",
                    scan_type=ScanType.FIRMWARE,
                    metadata={
                        "related_asset": t.related_asset,
                        "iso_21434_clause": t.iso_21434_clause,
                        "artifact_type": "attack_tree",
                        "nodes": t.nodes,
                        "scanner_version": self.VERSION,
                    },
                )
            )
        return results

    def _risk_summary_result(self, risk_summary: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            rule_id="RISK-SUMMARY-001",
            title="Firmware Security Risk Summary",
            description="Aggregated risk view across firmware findings (prioritization + audit summary).",
            severity="HIGH",
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "risk_summary",
                "risk_summary": risk_summary,
                "scanner_version": self.VERSION,
            },
        )

    def _confidence_result(self, confidence: Dict[str, Any]) -> ScanResult:
        score = confidence.get("confidence_score_0_100", 0)
        sev = "HIGH" if score >= 75 else ("MEDIUM" if score >= 50 else "LOW")
        return ScanResult(
            rule_id="CONFIDENCE-001",
            title="Firmware Analysis Confidence Score",
            description="Transparent confidence score for baseline firmware assessment. Improves with extraction/SBOM/CVE/boot chain evidence.",
            severity=sev,
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "confidence_score",
                "confidence": confidence,
                "scanner_version": self.VERSION,
            },
        )

    def _sbom_result(self, sbom: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            rule_id="SBOM-001",
            title="Firmware SBOM (Best-effort)",
            description="SBOM extracted/loaded for firmware. Use with offline CVE correlation for vulnerability visibility.",
            severity="MEDIUM",
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "sbom",
                "sbom": sbom,
                "scanner_version": self.VERSION,
            },
        )

    def _cve_correlation_result(self, cve_corr: List[Dict[str, Any]]) -> ScanResult:
        # Determine worst severity in correlations
        sev_map = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
        worst = "LOW"
        for c in cve_corr:
            s = str(c.get("severity", "UNKNOWN")).upper()
            if sev_map.get(s, 0) > sev_map.get(worst, 0):
                worst = s
        worst = worst if worst in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "MEDIUM"

        return ScanResult(
            rule_id="CVE-001",
            title="Offline CVE Correlation (From SBOM)",
            description="CVE matches correlated using offline CVE DB mapping provided in configuration.",
            severity=worst,
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "cve_correlation",
                "matches": cve_corr[:500],
                "scanner_version": self.VERSION,
            },
        )

    def _secure_boot_chain_result(self, boot_chain: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            rule_id="BOOTCHAIN-001",
            title="Secure Boot Chain Visualization (Baseline)",
            description="Baseline secure boot chain visualization and evidence requirements.",
            severity="LOW",
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "secure_boot_chain",
                "secure_boot_chain": boot_chain,
                "scanner_version": self.VERSION,
            },
        )

    def _linkage_result(self, linkage: Dict[str, Any]) -> ScanResult:
        return ScanResult(
            rule_id="LINKAGE-001",
            title="Firmware → OTA → TARA Traceability Links",
            description="Cross-reference hooks connecting firmware findings to OTA compliance and TARA threat scenarios.",
            severity="LOW",
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "linkage",
                "linkage": linkage,
                "scanner_version": self.VERSION,
            },
        )

    def _evidence_export_result(self, rule_id: str, path: str, fmt: str) -> ScanResult:
        return ScanResult(
            rule_id=rule_id,
            title=f"Firmware Evidence Export Generated ({fmt})",
            description=f"Evidence pack exported successfully: {path}",
            severity="LOW",
            scan_type=ScanType.FIRMWARE,
            metadata={
                "artifact_type": "evidence_export",
                "format": fmt,
                "path": path,
                "scanner_version": self.VERSION,
            },
        )
