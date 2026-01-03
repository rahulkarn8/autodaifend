"""
Production-Grade Static Code Scanner (Automotive)
- AUTOSAR Classic / Adaptive + ROS2 + General secure coding rules
- ISO/SAE 21434 clause mapping + CWE mapping
- Pattern scanning with:
  - precompiled regex
  - file size caps
  - concurrency
  - time budget / timeouts
  - de-duplication
- Bandit integration (stable JSON output via CLI)
- Optional LLM validation + fix generation engine
- Audit-ready evidence output (JSON + SARIF + ISO21434 evidence report)
- Optional "self-healing" mode:
  - applies patches
  - creates git branch + commit (optional)
  - leaves full evidence trail

Drop-in replacement for your existing StaticCodeScanner.
"""

from __future__ import annotations

import os
import re
import json
import time
import uuid
import shutil
import hashlib
import fnmatch
import logging
import pathlib
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

# --- Your app imports (kept compatible with your current architecture) ---
from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.base import BaseScanner


# =========================
# Logging
# =========================
logger = logging.getLogger("StaticCodeScanner")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter(
        fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )
    handler.setFormatter(formatter)
    logger.addHandler(handler)
logger.setLevel(logging.INFO)


# =========================
# Data models
# =========================

@dataclass(frozen=True)
class RuleMapping:
    """
    Audit-grade mapping for a security rule.

    NOTE: ISO/SAE 21434 clause numbering varies by edition and usage.
    We store:
      - iso21434_refs: references to concept areas / clauses as used in many audits
      - unece_refs: optional hooks to R155/R156 evidence
      - cwe: Common Weakness Enumeration IDs
    """
    rule_id: str
    name: str
    severity: str  # critical/high/medium/low/info
    description: str
    pattern: str
    tags: Tuple[str, ...] = ()
    cwe: Tuple[str, ...] = ()
    iso21434_refs: Tuple[str, ...] = ()
    unece_refs: Tuple[str, ...] = ()
    fix_guidance: str = ""


@dataclass
class Finding:
    """Internal normalized finding for dedupe + evidence + optional LLM pipeline."""
    rule: RuleMapping
    file_path: str
    line_number: int
    line_text: str
    match_text: str
    confidence: float  # 0.0-1.0
    evidence: Dict[str, Any]
    scanner: str = "StaticCodeScanner"


@dataclass
class PatchPlan:
    """Represents a proposed or applied patch."""
    file_path: str
    original_excerpt: str
    patched_excerpt: str
    patch_unified_diff: str
    rationale: str
    confidence: float
    rule_id: str
    applied: bool = False
    error: Optional[str] = None


# =========================
# Helpers
# =========================

def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def _sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()

def _safe_relpath(path: str, base: str) -> str:
    try:
        return str(pathlib.Path(path).resolve().relative_to(pathlib.Path(base).resolve()))
    except Exception:
        return str(path)

def _normalize_severity(sev: str) -> str:
    s = (sev or "").strip().lower()
    if s in {"critical", "high", "medium", "low", "info"}:
        return s
    if s in {"sev1"}:
        return "critical"
    if s in {"sev2"}:
        return "high"
    if s in {"sev3"}:
        return "medium"
    if s in {"sev4"}:
        return "low"
    return "medium"

def _clamp01(x: float) -> float:
    if x < 0.0:
        return 0.0
    if x > 1.0:
        return 1.0
    return float(x)

def _is_text_file(path: str, max_probe: int = 4096) -> bool:
    # Heuristic: detect binary by NUL bytes
    try:
        with open(path, "rb") as f:
            chunk = f.read(max_probe)
        return b"\x00" not in chunk
    except Exception:
        return False

def _read_text_lines(path: str, max_bytes: int) -> List[str]:
    # Read file safely up to max_bytes to avoid huge-file blowups.
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            # Truncated read to enforce scan budget
            data = data[:max_bytes]
        return data.decode("utf-8", errors="ignore").splitlines(True)
    except Exception:
        return []

def _should_skip_dir(dirname: str, skip_dirs: set) -> bool:
    d = dirname.lower()
    return d in skip_dirs

def _matches_any(path: str, patterns: Iterable[str]) -> bool:
    for p in patterns:
        if fnmatch.fnmatch(path, p):
            return True
    return False


# =========================
# Optional LLM Engine
# =========================

class LLMClient:
    """
    Interface for an LLM client.
    Keep your scanner production-grade by allowing LLM to be optional, controllable, and logged.

    Implementations should:
      - enforce timeouts
      - not exfiltrate sensitive code unless explicitly allowed
      - support redaction
    """
    def is_enabled(self) -> bool:
        return False

    def validate_finding(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Returns:
          {
            "verdict": "true_positive"|"false_positive"|"needs_review",
            "confidence": 0.0-1.0,
            "notes": "...",
            "suggested_fix": { ... }  # optional
          }
        """
        return {"verdict": "needs_review", "confidence": 0.5, "notes": "LLM disabled."}

    def propose_fix(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Returns:
          {
            "confidence": 0.0-1.0,
            "rationale": "...",
            "patch": {
               "file_path": "...",
               "original_excerpt": "...",
               "patched_excerpt": "...",
               "unified_diff": "..."
            }
          }
        """
        return {"confidence": 0.0, "rationale": "LLM disabled.", "patch": None}


class OpenAIChatLLMClient(LLMClient):
    """
    Minimal OpenAI LLM client (optional).
    - Uses env var: OPENAI_API_KEY
    - Uses model name: LLM_MODEL (default: gpt-4.1-mini)  (you can change)
    - Uses REST via python stdlib subprocess(curl) to avoid adding deps.

    NOTE: In many OEM contexts, you should disable LLM or run it on-prem / VPC.
    """
    def __init__(
        self,
        enabled: bool = False,
        allow_code_exfiltration: bool = False,
        timeout_s: int = 20,
        max_chars: int = 6000,
    ) -> None:
        self._enabled = bool(enabled)
        self._allow_code_exfiltration = bool(allow_code_exfiltration)
        self._timeout_s = int(timeout_s)
        self._max_chars = int(max_chars)
        self._api_key = os.getenv("OPENAI_API_KEY", "")
        self._model = os.getenv("LLM_MODEL", "gpt-4.1-mini")

    def is_enabled(self) -> bool:
        return self._enabled and bool(self._api_key)

    def _redact(self, s: str) -> str:
        # Basic redaction of obvious secrets in prompts
        s = re.sub(r"(?i)(password|secret|token|api[_-]?key)\s*=\s*['\"][^'\"]+['\"]", r"\1 = \"[REDACTED]\"", s)
        s = re.sub(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", "[REDACTED_KEY_BLOCK]", s, flags=re.S)
        return s

    def _truncate(self, s: str) -> str:
        if len(s) <= self._max_chars:
            return s
        return s[: self._max_chars] + "\n...[TRUNCATED]"

    def _call_openai(self, messages: List[Dict[str, str]]) -> Dict[str, Any]:
        """
        Calls OpenAI Chat Completions via curl to avoid extra dependencies.
        If you already use openai python SDK, replace this with SDK call.
        """
        # Guardrails
        if not self.is_enabled():
            return {"error": "LLM not enabled or missing API key."}

        payload = {
            "model": self._model,
            "messages": messages,
            "temperature": 0.2,
        }

        # Use curl (present almost everywhere). You can swap to requests/openai SDK.
        cmd = [
            "curl", "-sS",
            "-H", "Content-Type: application/json",
            "-H", f"Authorization: Bearer {self._api_key}",
            "-d", json.dumps(payload),
            "https://api.openai.com/v1/chat/completions",
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self._timeout_s)
            if proc.returncode != 0:
                return {"error": proc.stderr.strip() or "OpenAI call failed."}
            return json.loads(proc.stdout)
        except subprocess.TimeoutExpired:
            return {"error": "LLM call timeout."}
        except Exception as e:
            return {"error": f"LLM call error: {e}"}

    def validate_finding(self, context: Dict[str, Any]) -> Dict[str, Any]:
        # If exfiltration is not allowed, we only send metadata (no full code).
        safe_context = dict(context)
        if not self._allow_code_exfiltration:
            safe_context.pop("file_content", None)
            safe_context.pop("surrounding_code", None)

        prompt = self._truncate(self._redact(json.dumps(safe_context, ensure_ascii=False, indent=2)))

        messages = [
            {"role": "system", "content": "You are an automotive secure coding reviewer for ISO/SAE 21434 and ROS2/AUTOSAR code. Be strict, minimize false positives, and return ONLY valid JSON."},
            {"role": "user", "content": f"""
Validate whether the static rule match is a true security issue.

Return JSON with:
- verdict: "true_positive" | "false_positive" | "needs_review"
- confidence: number 0.0-1.0
- notes: string
- recommended_controls: list of strings (optional)
- iso21434_evidence: list of strings (optional)

Context:
{prompt}
""".strip()},
        ]

        resp = self._call_openai(messages)
        try:
            content = resp["choices"][0]["message"]["content"]
            return json.loads(content)
        except Exception:
            # fail-safe: do not block pipeline
            return {"verdict": "needs_review", "confidence": 0.5, "notes": "LLM response not parseable.", "raw": resp}

    def propose_fix(self, context: Dict[str, Any]) -> Dict[str, Any]:
        safe_context = dict(context)
        if not self._allow_code_exfiltration:
            safe_context.pop("file_content", None)  # must be enabled explicitly
        prompt = self._truncate(self._redact(json.dumps(safe_context, ensure_ascii=False, indent=2)))

        messages = [
            {"role": "system", "content": "You are an expert secure coding assistant for automotive software. Return ONLY valid JSON and propose minimal, safe patches."},
            {"role": "user", "content": f"""
Propose a secure minimal fix for the issue, and provide a unified diff.

Return JSON:
- confidence: number 0.0-1.0
- rationale: string
- patch: {{
    file_path: string,
    original_excerpt: string,
    patched_excerpt: string,
    unified_diff: string
  }}

Context:
{prompt}
""".strip()},
        ]
        resp = self._call_openai(messages)
        try:
            content = resp["choices"][0]["message"]["content"]
            return json.loads(content)
        except Exception:
            return {"confidence": 0.0, "rationale": "LLM response not parseable.", "patch": None, "raw": resp}


# =========================
# Evidence output
# =========================

class EvidenceWriter:
    def __init__(self, output_dir: str) -> None:
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def write_json(self, filename: str, data: Dict[str, Any]) -> str:
        path = os.path.join(self.output_dir, filename)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        return path

    def write_text(self, filename: str, text: str) -> str:
        path = os.path.join(self.output_dir, filename)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
        return path

    def write_sarif(self, filename: str, sarif: Dict[str, Any]) -> str:
        return self.write_json(filename, sarif)


# =========================
# Git self-healing helpers
# =========================

class GitHelper:
    def __init__(self, repo_root: str) -> None:
        self.repo_root = repo_root

    def _run(self, args: List[str], timeout_s: int = 15) -> Tuple[int, str, str]:
        try:
            proc = subprocess.run(
                ["git"] + args,
                cwd=self.repo_root,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return proc.returncode, proc.stdout, proc.stderr
        except Exception as e:
            return 1, "", str(e)

    def is_git_repo(self) -> bool:
        code, _, _ = self._run(["rev-parse", "--is-inside-work-tree"])
        return code == 0

    def create_branch(self, name: str) -> bool:
        code, _, _ = self._run(["checkout", "-b", name])
        return code == 0

    def add(self, paths: List[str]) -> bool:
        code, _, _ = self._run(["add"] + paths)
        return code == 0

    def commit(self, message: str) -> bool:
        code, _, _ = self._run(["commit", "-m", message])
        return code == 0


# =========================
# Production-grade scanner
# =========================

class StaticCodeScanner(BaseScanner):
    """Production-grade static code analysis scanner for automotive software."""

    SCANNER_NAME = "StaticCodeScanner"
    SCANNER_VERSION = "3.0.0"

    # ---- Rule packs (regex are signals; LLM & contextual scoring can reduce noise) ----

    AUTOSAR_CLASSIC_RULES: Dict[str, RuleMapping] = {
        "AUTOSAR_001": RuleMapping(
            rule_id="AUTOSAR_001",
            name="Unsafe memory operations",
            pattern=r"\b(memcpy|strcpy|sprintf|gets)\s*\(",
            severity="high",
            description="Use of unsafe memory functions can lead to buffer overflows.",
            tags=("autosar", "memory_safety"),
            cwe=("CWE-120", "CWE-121", "CWE-242"),
            iso21434_refs=("ISO21434:SecureCoding", "ISO21434:VerificationValidation"),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Prefer safer bounded variants (e.g., memcpy_s/strncpy_s), validate sizes, and enforce bounds checks.",
        ),
        "AUTOSAR_002": RuleMapping(
            rule_id="AUTOSAR_002",
            name="Missing input validation on CAN receive/read",
            pattern=r"\bCAN\b.*\b(read|receive)\b",
            severity="medium",
            description="CAN bus data should be validated before use (range, length, freshness, sender authenticity).",
            tags=("autosar", "can", "input_validation"),
            cwe=("CWE-20",),
            iso21434_refs=("ISO21434:ThreatAnalysisRiskAssessment", "ISO21434:SecureCoding"),
            unece_refs=("UNECE-R155:SecurityMonitoring",),
            fix_guidance="Validate DLC/length, expected IDs, signal ranges; apply authenticity where available; reject malformed frames.",
        ),
        "AUTOSAR_003": RuleMapping(
            rule_id="AUTOSAR_003",
            name="Hardcoded credentials or secrets",
            pattern=r"(?i)\b(password|secret|token|api[_-]?key|private[_-]?key)\b\s*=\s*[\"'][^\"']+[\"']",
            severity="critical",
            description="Hardcoded credentials pose a critical security risk.",
            tags=("autosar", "secrets"),
            cwe=("CWE-798", "CWE-259"),
            iso21434_refs=("ISO21434:CybersecurityManagement", "ISO21434:SecureCoding"),
            unece_refs=("UNECE-R155:OrgSecurity",),
            fix_guidance="Move secrets to secure storage (HSM/TPM/keystore), use environment or credential provider, rotate exposed secrets.",
        ),
        "AUTOSAR_004": RuleMapping(
            rule_id="AUTOSAR_004",
            name="Potential unencrypted in-vehicle communication",
            pattern=r"\b(CAN|LIN|FlexRay)\b.*\b(send|transmit)\b",
            severity="high",
            description="Sensitive data should be protected in transit (authenticity/integrity; encryption where applicable).",
            tags=("autosar", "comm"),
            cwe=("CWE-319",),
            iso21434_refs=("ISO21434:SecurityConcept", "ISO21434:ProductDevelopment"),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Add message authentication and integrity; encrypt where feasible; segregate networks; validate endpoints.",
        ),
        "AUTOSAR_005": RuleMapping(
            rule_id="AUTOSAR_005",
            name="OTA update without auth/integrity signal",
            pattern=r"\b(OTA|firmware)\b.*\b(update|upgrade)\b",
            severity="critical",
            description="OTA updates must include authentication, integrity, anti-rollback, and secure boot chain.",
            tags=("autosar", "ota"),
            cwe=("CWE-494", "CWE-345"),
            iso21434_refs=("ISO21434:ProductDevelopment", "ISO21434:VerificationValidation"),
            unece_refs=("UNECE-R156:SoftwareUpdateManagement", "UNECE-R155:RiskMitigation"),
            fix_guidance="Require signed updates, verify signatures, enforce anti-rollback, log update events, and validate server identity.",
        ),
    }

    ROS2_RULES: Dict[str, RuleMapping] = {
        "ROS2_001": RuleMapping(
            rule_id="ROS2_001",
            name="ROS2 subscription without integrity/auth context",
            pattern=r"\b(create_subscription|Subscriber)\b",
            severity="medium",
            description="Topic subscriptions should validate message integrity and enforce permissions (SROS2) where applicable.",
            tags=("ros2", "dds", "access_control"),
            cwe=("CWE-284", "CWE-345"),
            iso21434_refs=("ISO21434:SecureCoding", "ISO21434:VerificationValidation"),
            unece_refs=("UNECE-R155:SecurityMonitoring",),
            fix_guidance="Enable SROS2, enforce permissions.xml, validate message schema and ranges, and use DDS security where feasible.",
        ),
        "ROS2_002": RuleMapping(
            rule_id="ROS2_002",
            name="ROS2 service without access control",
            pattern=r"\b(create_service|Service)\b",
            severity="high",
            description="Services should implement authentication/authorization and restrict callers.",
            tags=("ros2", "service", "access_control"),
            cwe=("CWE-306", "CWE-284"),
            iso21434_refs=("ISO21434:SecurityConcept", "ISO21434:ProductDevelopment"),
            unece_refs=("UNECE-R155:OrgSecurity",),
            fix_guidance="Enable SROS2 policies; gate service calls; validate request payloads; log and rate-limit callers.",
        ),
        "ROS2_003": RuleMapping(
            rule_id="ROS2_003",
            name="DDS communication without clear security configuration signal",
            pattern=r"\b(rmw_|DDS)\b",
            severity="high",
            description="DDS communication should use DDS Security (governance/permissions) and encryption where required.",
            tags=("ros2", "dds", "encryption"),
            cwe=("CWE-319",),
            iso21434_refs=("ISO21434:SecurityConcept", "ISO21434:ProductDevelopment"),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Enable DDS Security plugins, configure governance/permissions XML, use PKI, and enforce encryption/auth.",
        ),
    }

    GENERAL_RULES: Dict[str, RuleMapping] = {
        "GEN_001": RuleMapping(
            rule_id="GEN_001",
            name="SQL injection risk (string concatenation into queries)",
            pattern=r"(?i)\b(execute|query)\b.*\+",
            severity="high",
            description="String concatenation in queries can lead to SQL injection.",
            tags=("general", "injection"),
            cwe=("CWE-89",),
            iso21434_refs=("ISO21434:SecureCoding",),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Use parameterized queries / prepared statements; avoid string concatenation; validate and encode inputs.",
        ),
        "GEN_002": RuleMapping(
            rule_id="GEN_002",
            name="Command injection risk (process execution)",
            pattern=r"\b(system|exec|popen|subprocess)\s*\(",
            severity="high",
            description="System command execution should validate inputs and avoid shell=True patterns.",
            tags=("general", "injection"),
            cwe=("CWE-78",),
            iso21434_refs=("ISO21434:SecureCoding",),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Avoid shell invocation; use argument arrays; validate inputs; restrict allowed commands; least privilege.",
        ),
        "GEN_003": RuleMapping(
            rule_id="GEN_003",
            name="Weak cryptographic functions",
            pattern=r"\b(MD5|SHA1|DES)\b\s*\(",
            severity="medium",
            description="Weak crypto should be replaced with stronger alternatives (SHA-256+, AES-GCM, etc.).",
            tags=("general", "crypto"),
            cwe=("CWE-327",),
            iso21434_refs=("ISO21434:SecurityConcept", "ISO21434:SecureCoding"),
            unece_refs=("UNECE-R155:RiskMitigation",),
            fix_guidance="Use modern algorithms and modes; prefer vetted crypto libraries; enforce key management.",
        ),
        "GEN_004": RuleMapping(
            rule_id="GEN_004",
            name="Missing or empty error handling",
            pattern=r"(?m)^\s*try:\s*$|^\s*except\s*:\s*pass\s*$",
            severity="low",
            description="Missing or empty error handling can hide security issues and reduce detection.",
            tags=("general", "error_handling"),
            cwe=("CWE-391",),
            iso21434_refs=("ISO21434:VerificationValidation",),
            unece_refs=(),
            fix_guidance="Handle exceptions explicitly; log securely; avoid blanket except; propagate or remediate safely.",
        ),
    }

    def __init__(self) -> None:
        super().__init__(ScanType.STATIC_CODE)

        self.supported_extensions = {".c", ".cpp", ".h", ".hpp", ".py", ".java", ".cs"}

        # Precompile regex for performance
        self._compiled_rules: Dict[str, re.Pattern] = {}
        for pack in (self.AUTOSAR_CLASSIC_RULES, self.ROS2_RULES, self.GENERAL_RULES):
            for rid, rule in pack.items():
                try:
                    self._compiled_rules[rid] = re.compile(rule.pattern, re.IGNORECASE)
                except re.error as e:
                    logger.error("Invalid regex for rule %s: %s", rid, e)

        # Optional LLM client (disabled by default)
        self._llm = OpenAIChatLLMClient(
            enabled=bool(os.getenv("LLM_ENABLED", "0") == "1"),
            allow_code_exfiltration=bool(os.getenv("LLM_ALLOW_CODE_EXFIL", "0") == "1"),
            timeout_s=int(os.getenv("LLM_TIMEOUT_S", "20")),
            max_chars=int(os.getenv("LLM_MAX_CHARS", "6000")),
        )
    
    def supports_platform(self, platform_type: PlatformType) -> bool:
        return platform_type in {
            PlatformType.AUTOSAR_CLASSIC,
            PlatformType.AUTOSAR_ADAPTIVE,
            PlatformType.ROS2,
            PlatformType.CUSTOM,
            PlatformType.MIXED,
        }
    
    # -------------------------
    # Main entry
    # -------------------------
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        """
        configuration options (safe defaults):
          - source_path: str (default "./")
          - max_file_bytes: int (default 2_000_000)
          - max_total_files: int (default 25_000)
          - max_workers: int (default min(16, os.cpu_count()))
          - scan_timeout_s: int (default 120)
          - include_globs: list[str] (optional)
          - exclude_globs: list[str] (optional)
          - enable_bandit: bool (default True)
          - enable_llm_validation: bool (default False)
          - enable_self_heal: bool (default False)
          - self_heal_apply: bool (default False)  # if False, only proposes patches
          - self_heal_git: bool (default False)    # create branch + commit if repo
          - output_dir: str (default "./scan_evidence")
        """
        cfg = configuration or {}

        source_path = cfg.get("source_path", "./")
        source_path = os.path.abspath(source_path)

        if not os.path.exists(source_path):
            logger.warning("Source path does not exist: %s", source_path)
            return []
        
        scan_id = cfg.get("scan_id") or str(uuid.uuid4())
        scan_started = time.time()
        scan_timeout_s = int(cfg.get("scan_timeout_s", 120))

        output_dir = cfg.get("output_dir", os.path.join(source_path, "scan_evidence"))
        evidence = EvidenceWriter(output_dir=output_dir)

        # Determine rules based on platform
        rules = self._select_rules(project)

        # Gather files
        file_list = self._discover_files(
            root=source_path,
            include_globs=cfg.get("include_globs"),
            exclude_globs=cfg.get("exclude_globs"),
            max_total_files=int(cfg.get("max_total_files", 25000)),
        )

        # Pattern scan
        max_workers = int(cfg.get("max_workers", max(2, min(16, (os.cpu_count() or 4)))))
        max_file_bytes = int(cfg.get("max_file_bytes", 2_000_000))

        findings: List[Finding] = []
        dedupe = set()

        logger.info("Scanning %d files with %d workers (timeout=%ss)", len(file_list), max_workers, scan_timeout_s)

        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futures = []
            for fpath in file_list:
                futures.append(ex.submit(self._scan_file, fpath, source_path, rules, max_file_bytes, scan_started, scan_timeout_s))

            for fut in as_completed(futures):
                if time.time() - scan_started > scan_timeout_s:
                    logger.warning("Scan timed out; stopping result collection.")
                    break
                try:
                    file_findings = fut.result()
                    for fd in file_findings:
                        key = self._dedupe_key(fd)
                        if key in dedupe:
                            continue
                        dedupe.add(key)
                        findings.append(fd)
                except Exception:
                    continue

        # Bandit scan (optional)
        enable_bandit = bool(cfg.get("enable_bandit", True))
        if enable_bandit and self._has_python_files(source_path):
            bandit_findings = self._bandit_scan(source_path, scan_started, scan_timeout_s)
            for bf in bandit_findings:
                key = self._dedupe_key(bf)
                if key in dedupe:
                    continue
                dedupe.add(key)
                findings.append(bf)

        # Optional LLM validation + fix engine
        enable_llm_validation = bool(cfg.get("enable_llm_validation", False))
        enable_self_heal = bool(cfg.get("enable_self_heal", False))
        self_heal_apply = bool(cfg.get("self_heal_apply", False))
        self_heal_git = bool(cfg.get("self_heal_git", False))

        patch_plans: List[PatchPlan] = []
        llm_summary: Dict[str, Any] = {"enabled": False}

        if (enable_llm_validation or enable_self_heal) and self._llm.is_enabled():
            llm_summary["enabled"] = True
            findings, patch_plans, llm_summary = self._llm_pipeline(
                findings=findings,
                source_root=source_path,
                scan_started=scan_started,
                scan_timeout_s=scan_timeout_s,
                validate=enable_llm_validation,
                propose_fixes=enable_self_heal,
                apply_fixes=self_heal_apply,
                git_commit=self_heal_git,
            )
        elif enable_llm_validation or enable_self_heal:
            llm_summary["enabled"] = False
            llm_summary["note"] = "LLM requested but not enabled or missing OPENAI_API_KEY."

        # Convert to your app ScanResult model
        scan_results = [self._to_scan_result(fd, project, source_path, scan_id) for fd in findings]

        # Evidence outputs
        run_summary = self._build_run_summary(
            scan_id=scan_id,
            project=project,
            source_path=source_path,
            started_at=_utc_now_iso(),
            duration_s=round(time.time() - scan_started, 3),
            file_count=len(file_list),
            finding_count=len(scan_results),
            llm_summary=llm_summary,
            patch_plans=patch_plans,
        )

        evidence.write_json("run_summary.json", run_summary)
        evidence.write_json("findings.json", self._findings_json(findings))
        evidence.write_sarif("findings.sarif", self._to_sarif(project, findings, scan_id))
        evidence.write_json("iso21434_evidence.json", self._iso21434_evidence_report(project, findings, scan_id))
        evidence.write_json("patch_plans.json", {"patches": [pp.__dict__ for pp in patch_plans]})

        # Provide an easy pointer in metadata for downstream UI
        for r in scan_results:
            try:
                md = getattr(r, "scan_metadata", None)
                if isinstance(md, dict):
                    md["evidence_dir"] = output_dir
                else:
                    # If your model doesn't allow dict, ignore safely
                    pass
            except Exception:
                pass

        return scan_results

    # -------------------------
    # Rule selection
    # -------------------------
    def _select_rules(self, project: Project) -> Dict[str, RuleMapping]:
        rules = dict(self.GENERAL_RULES)
        pt = project.platform_type
        if pt == PlatformType.AUTOSAR_CLASSIC:
            rules.update(self.AUTOSAR_CLASSIC_RULES)
        elif pt == PlatformType.ROS2:
            rules.update(self.ROS2_RULES)
        elif pt == PlatformType.AUTOSAR_ADAPTIVE:
            # Adaptive often includes SOME/IP + POSIX-like plus ROS2 in many stacks
            rules.update(self.AUTOSAR_CLASSIC_RULES)
            rules.update(self.ROS2_RULES)
        elif pt == PlatformType.MIXED:
            # MIXED platform: include all rules for comprehensive scanning
            rules.update(self.AUTOSAR_CLASSIC_RULES)
            rules.update(self.ROS2_RULES)
        else:
            # CUSTOM: keep general; you can extend via config in future
            pass
        return rules

    # -------------------------
    # File discovery
    # -------------------------
    def _discover_files(
        self,
        root: str,
        include_globs: Optional[List[str]],
        exclude_globs: Optional[List[str]],
        max_total_files: int,
    ) -> List[str]:
        skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea", ".gradle", "build", "dist", "out"}

        discovered: List[str] = []
        root_path = pathlib.Path(root)

        include_globs = include_globs or []
        exclude_globs = exclude_globs or []

        for dirpath, dirnames, filenames in os.walk(root):
            # prune dirs
            dirnames[:] = [d for d in dirnames if not _should_skip_dir(d, skip_dirs)]

            for filename in filenames:
                if len(discovered) >= max_total_files:
                    logger.warning("Reached max_total_files=%d, stopping discovery.", max_total_files)
                    return discovered

                full = os.path.join(dirpath, filename)
                p = pathlib.Path(full)

                if p.suffix.lower() not in self.supported_extensions:
                    continue

                rel = _safe_relpath(full, root)
                # Exclude globs
                if exclude_globs and _matches_any(rel, exclude_globs):
                    continue
                # Include globs (if provided)
                if include_globs and not _matches_any(rel, include_globs):
                    continue
                
                # Skip non-text files
                if not _is_text_file(full):
                    continue
        
                discovered.append(full)

        return discovered

    # -------------------------
    # File scan
    # -------------------------
    def _scan_file(
        self,
        file_path: str,
        source_root: str,
        rules: Dict[str, RuleMapping],
        max_file_bytes: int,
        scan_started: float,
        scan_timeout_s: int,
    ) -> List[Finding]:
        if time.time() - scan_started > scan_timeout_s:
            return []

        try:
            st = os.stat(file_path)
            if st.st_size <= 0:
                return []
            if st.st_size > max_file_bytes:
                # Skip huge files; log as info (not error)
                return []
        except Exception:
            return []

        relpath = _safe_relpath(file_path, source_root)
        lines = _read_text_lines(file_path, max_bytes=max_file_bytes)
        if not lines:
            return []

        findings: List[Finding] = []
        # Minimal contextual confidence scoring:
        # - direct secret assignment = higher confidence
        # - generic ROS2 keyword = lower
        # LLM can later refine.
        for i, line in enumerate(lines, 1):
            if time.time() - scan_started > scan_timeout_s:
                break

            for rule_id, rule in rules.items():
                cre = self._compiled_rules.get(rule_id)
                if not cre:
                    continue
                m = cre.search(line)
                if not m:
                    continue

                match_text = m.group(0)[:200]
                confidence = self._base_confidence(rule_id, rule, line)

                evidence = {
                    "match": match_text,
                    "pattern": rule.pattern,
                    "hash": _sha256_text(f"{rule_id}:{relpath}:{i}:{match_text}"),
                    "cwe": list(rule.cwe),
                    "iso21434": list(rule.iso21434_refs),
                    "unece": list(rule.unece_refs),
                    "tags": list(rule.tags),
                    "fix_guidance": rule.fix_guidance,
                }

                findings.append(
                    Finding(
                        rule=rule,
                        file_path=relpath,
                        line_number=i,
                        line_text=line.strip()[:4000],
                        match_text=match_text,
                        confidence=confidence,
                        evidence=evidence,
                        scanner=self.SCANNER_NAME,
                    )
                )

        return findings

    def _base_confidence(self, rule_id: str, rule: RuleMapping, line: str) -> float:
        l = line.strip()
        rid = rule_id.upper()

        if rid == "AUTOSAR_003":
            # hardcoded secrets: usually high confidence
            return 0.85
        if rid in {"AUTOSAR_001", "GEN_002", "GEN_001"}:
            return 0.70
        if rid in {"ROS2_001", "ROS2_003"}:
            # keywords can be noisy
            return 0.45
        if "TODO" in l or l.startswith("//") or l.startswith("#"):
            return 0.25
        return 0.55

    def _dedupe_key(self, f: Finding) -> str:
        # Stable dedupe key
        return _sha256_text(f"{f.rule.rule_id}|{f.file_path}|{f.line_number}|{f.match_text}")

    # -------------------------
    # Bandit scan via CLI JSON
    # -------------------------
    def _has_python_files(self, source_path: str) -> bool:
        for dirpath, dirnames, filenames in os.walk(source_path):
            dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__", ".venv"}]
            if any(fn.lower().endswith(".py") for fn in filenames):
                return True
        return False

    def _bandit_scan(self, source_path: str, scan_started: float, scan_timeout_s: int) -> List[Finding]:
        if time.time() - scan_started > scan_timeout_s:
            return []

        # Use bandit CLI JSON to avoid internal API instability.
        tmpdir = os.path.join(source_path, ".bandit_tmp")
        os.makedirs(tmpdir, exist_ok=True)
        out_json = os.path.join(tmpdir, "bandit.json")

        cmd = ["bandit", "-r", source_path, "-f", "json", "-o", out_json]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(10, min(60, scan_timeout_s)))
            if proc.returncode not in (0, 1):  # bandit returns 1 if issues found
                return []
        except Exception:
            return []

        try:
            with open(out_json, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return []
        finally:
            # keep tmpdir for evidence if you want; otherwise cleanup
            try:
                shutil.rmtree(tmpdir, ignore_errors=True)
            except Exception:
                pass

        findings: List[Finding] = []
        severity_map = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

        for item in data.get("results", []):
            if time.time() - scan_started > scan_timeout_s:
                break

            filename = item.get("filename", "")
            rel = _safe_relpath(filename, source_path)
            test_id = item.get("test_id", "B000")
            sev = severity_map.get(item.get("issue_severity", "MEDIUM"), "medium")
            text = item.get("issue_text", "Bandit finding")
            line_number = int(item.get("line_number", 1))
            code = (item.get("code", "") or "").strip().splitlines()[:1]
            code_line = code[0].strip() if code else ""

            rule = RuleMapping(
                rule_id=f"BANDIT_{test_id}",
                name=item.get("test_name", "Bandit"),
                severity=sev,
                description=text,
                pattern=f"bandit:{test_id}",
                tags=("bandit", "python"),
                cwe=tuple(item.get("cwe", {}).get("id", "") for _ in [0] if item.get("cwe")),
                iso21434_refs=("ISO21434:SecureCoding", "ISO21434:VerificationValidation"),
                unece_refs=(),
                fix_guidance="Follow Bandit recommendation; apply secure coding patterns and validate inputs.",
            )

            confidence = 0.6
            conf = (item.get("issue_confidence") or "MEDIUM").upper()
            if conf == "HIGH":
                confidence = 0.75
            elif conf == "LOW":
                confidence = 0.45

            evidence = {
                "bandit": {
                    "test_id": test_id,
                    "severity": item.get("issue_severity"),
                    "confidence": item.get("issue_confidence"),
                },
                "hash": _sha256_text(f"{rule.rule_id}:{rel}:{line_number}:{text}"),
                "iso21434": list(rule.iso21434_refs),
            }

            findings.append(
                Finding(
                    rule=rule,
                    file_path=rel,
                    line_number=line_number,
                    line_text=code_line[:4000],
                    match_text=text[:200],
                    confidence=_clamp01(confidence),
                    evidence=evidence,
                    scanner="Bandit",
                )
            )

        return findings

    # -------------------------
    # LLM pipeline (validation + fixes)
    # -------------------------
    def _llm_pipeline(
        self,
        findings: List[Finding],
        source_root: str,
        scan_started: float,
        scan_timeout_s: int,
        validate: bool,
        propose_fixes: bool,
        apply_fixes: bool,
        git_commit: bool,
    ) -> Tuple[List[Finding], List[PatchPlan], Dict[str, Any]]:
        """
        - validate: LLM labels findings TP/FP/needs_review and recalibrates confidence
        - propose_fixes: LLM proposes patch diffs for higher-severity findings
        - apply_fixes: applies patch if safe
        - git_commit: creates branch+commit if git repo
        """
        summary: Dict[str, Any] = {
            "validate": validate,
            "propose_fixes": propose_fixes,
            "apply_fixes": apply_fixes,
            "git_commit": git_commit,
            "validated": 0,
            "filtered_out": 0,
            "patched": 0,
            "notes": [],
        }
        patches: List[PatchPlan] = []

        # Guard: time
        if time.time() - scan_started > scan_timeout_s:
            summary["notes"].append("Skipped LLM pipeline due to timeout.")
            return findings, patches, summary

        # Validate findings (reduce noise)
        filtered: List[Finding] = []
        for f in findings:
            if time.time() - scan_started > scan_timeout_s:
                summary["notes"].append("Stopped LLM validation due to timeout.")
                break

            if not validate:
                filtered.append(f)
                continue

            ctx = self._llm_context_for_finding(f, source_root)
            verdict = self._llm.validate_finding(ctx)

            summary["validated"] += 1

            v = (verdict.get("verdict") or "needs_review").strip().lower()
            llm_conf = float(verdict.get("confidence", 0.5) or 0.5)
            llm_conf = _clamp01(llm_conf)

            # Combine confidence conservatively
            combined = _clamp01(0.6 * f.confidence + 0.4 * llm_conf)

            # Attach LLM review into evidence
            f.evidence["llm_validation"] = verdict
            f.confidence = combined  # type: ignore (dataclass not frozen)

            if v == "false_positive":
                summary["filtered_out"] += 1
                continue

            filtered.append(f)

        # Propose/apply fixes for high/critical (or high confidence)
        if propose_fixes:
            repo = GitHelper(source_root)
            branch_name = f"autofix/{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6]}"
            did_branch = False

            for f in filtered:
                if time.time() - scan_started > scan_timeout_s:
                    summary["notes"].append("Stopped fix generation due to timeout.")
                    break

                sev = _normalize_severity(f.rule.severity)
                if sev not in {"critical", "high"}:
                    continue
                if f.confidence < 0.55:
                    continue

                ctx = self._llm_context_for_finding(f, source_root, include_file=True)
                resp = self._llm.propose_fix(ctx)
                patch = resp.get("patch")
                if not patch:
                    continue

                pp = PatchPlan(
                    file_path=str(patch.get("file_path") or f.file_path),
                    original_excerpt=str(patch.get("original_excerpt") or ""),
                    patched_excerpt=str(patch.get("patched_excerpt") or ""),
                    patch_unified_diff=str(patch.get("unified_diff") or ""),
                    rationale=str(resp.get("rationale") or ""),
                    confidence=_clamp01(float(resp.get("confidence", 0.0) or 0.0)),
                    rule_id=f.rule.rule_id,
                    applied=False,
                )

                # Apply only if explicitly allowed and confidence high enough
                if apply_fixes and pp.confidence >= 0.70:
                    try:
                        abs_path = os.path.join(source_root, pp.file_path)
                        ok = self._apply_excerpt_patch(abs_path, pp.original_excerpt, pp.patched_excerpt)
                        pp.applied = ok
                        if ok:
                            summary["patched"] += 1
                    except Exception as e:
                        pp.error = str(e)

                patches.append(pp)

            # Optional git commit
            if git_commit and patches and repo.is_git_repo():
                # Only commit if we actually applied something
                applied_files = sorted({p.file_path for p in patches if p.applied})
                if applied_files:
                    if repo.create_branch(branch_name):
                        did_branch = True
                    if did_branch and repo.add(applied_files):
                        repo.commit(f"AutoDaifend: security autofix ({len(applied_files)} files)")

        return filtered, patches, summary

    def _llm_context_for_finding(self, f: Finding, source_root: str, include_file: bool = False) -> Dict[str, Any]:
        abs_path = os.path.join(source_root, f.file_path)
        surrounding = self._get_surrounding_code(abs_path, f.line_number, radius=6)
        ctx: Dict[str, Any] = {
            "rule_id": f.rule.rule_id,
            "rule_name": f.rule.name,
            "severity": f.rule.severity,
            "description": f.rule.description,
            "cwe": list(f.rule.cwe),
            "iso21434_refs": list(f.rule.iso21434_refs),
            "unece_refs": list(f.rule.unece_refs),
            "file_path": f.file_path,
            "line_number": f.line_number,
            "line_text": f.line_text,
            "match_text": f.match_text,
            "surrounding_code": surrounding,
            "fix_guidance": f.rule.fix_guidance,
        }
        if include_file:
            # IMPORTANT: only exfiltrated if LLM_ALLOW_CODE_EXFIL=1; client will remove otherwise
            ctx["file_content"] = self._read_file_limited(abs_path, limit_bytes=120_000)
        return ctx

    def _read_file_limited(self, path: str, limit_bytes: int) -> str:
        try:
            with open(path, "rb") as f:
                b = f.read(limit_bytes)
            return b.decode("utf-8", errors="ignore")
        except Exception:
            return ""

    def _get_surrounding_code(self, path: str, line_number: int, radius: int = 6) -> str:
        try:
            lines = _read_text_lines(path, max_bytes=200_000)
            if not lines:
                return ""
            start = max(1, line_number - radius)
            end = min(len(lines), line_number + radius)
            out = []
            for i in range(start, end + 1):
                prefix = ">> " if i == line_number else "   "
                out.append(f"{prefix}{i}: {lines[i-1].rstrip()}")
            return "\n".join(out)
        except Exception:
            return ""

    def _apply_excerpt_patch(self, abs_path: str, original_excerpt: str, patched_excerpt: str) -> bool:
        if not original_excerpt.strip() or not patched_excerpt.strip():
            return False
        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if original_excerpt not in content:
                return False
            new_content = content.replace(original_excerpt, patched_excerpt, 1)
            tmp = abs_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new_content)
            os.replace(tmp, abs_path)
            return True
        except Exception:
            return False

    # -------------------------
    # Conversion to app ScanResult
    # -------------------------
    def _to_scan_result(self, f: Finding, project: Project, source_root: str, scan_id: str) -> ScanResult:
        rule = f.rule
        severity = _normalize_severity(rule.severity)

        raw = dict(f.evidence)
        raw.update({
            "line": f.line_text,
            "confidence": round(float(f.confidence), 3),
            "match_text": f.match_text,
        })

        # NOTE: Keeping same field names you used earlier
        return ScanResult(
            rule_id=rule.rule_id,
            rule_name=rule.name,
            severity=severity,
            file_path=f.file_path,
            line_number=str(f.line_number),
            message=rule.description,
            raw_data=raw,
            scan_metadata={
                "scan_id": scan_id,
                "scanner": f.scanner,
                "scanner_version": self.SCANNER_VERSION,
                "platform": getattr(project.platform_type, "value", str(project.platform_type)),
                "iso21434_refs": list(rule.iso21434_refs),
                "cwe": list(rule.cwe),
                "timestamp_utc": _utc_now_iso(),
            },
        )

    # -------------------------
    # Evidence / Reports
    # -------------------------
    def _build_run_summary(
        self,
        scan_id: str,
        project: Project,
        source_path: str,
        started_at: str,
        duration_s: float,
        file_count: int,
        finding_count: int,
        llm_summary: Dict[str, Any],
        patch_plans: List[PatchPlan],
    ) -> Dict[str, Any]:
        return {
            "scan_id": scan_id,
            "scanner": self.SCANNER_NAME,
            "scanner_version": self.SCANNER_VERSION,
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform_type": getattr(project.platform_type, "value", str(project.platform_type)),
            },
            "source_path": source_path,
            "started_at_utc": started_at,
            "duration_s": duration_s,
            "files_scanned": file_count,
            "findings": finding_count,
            "llm": llm_summary,
            "self_heal": {
                "patch_count": len(patch_plans),
                "applied_count": sum(1 for p in patch_plans if p.applied),
            },
            "integrity": {
                "summary_hash": _sha256_text(f"{scan_id}|{started_at}|{finding_count}|{duration_s}"),
            },
        }

    def _findings_json(self, findings: List[Finding]) -> Dict[str, Any]:
        out = []
        for f in findings:
            out.append({
                "rule_id": f.rule.rule_id,
                "rule_name": f.rule.name,
                "severity": _normalize_severity(f.rule.severity),
                "file_path": f.file_path,
                "line_number": f.line_number,
                "match_text": f.match_text,
                "line_text": f.line_text,
                "confidence": round(float(f.confidence), 3),
                "cwe": list(f.rule.cwe),
                "iso21434_refs": list(f.rule.iso21434_refs),
                "unece_refs": list(f.rule.unece_refs),
                "tags": list(f.rule.tags),
                "evidence": f.evidence,
                "scanner": f.scanner,
            })
        return {"findings": out}

    def _to_sarif(self, project: Project, findings: List[Finding], scan_id: str) -> Dict[str, Any]:
        # SARIF 2.1.0 minimal
        rules_index: Dict[str, int] = {}
        sarif_rules: List[Dict[str, Any]] = []

        def ensure_rule(r: RuleMapping) -> int:
            if r.rule_id in rules_index:
                return rules_index[r.rule_id]
            idx = len(sarif_rules)
            rules_index[r.rule_id] = idx
            sarif_rules.append({
                "id": r.rule_id,
                "name": r.name,
                "shortDescription": {"text": r.description[:120]},
                "fullDescription": {"text": r.description},
                "help": {"text": r.fix_guidance or "See secure coding guidance."},
                "properties": {
                    "severity": _normalize_severity(r.severity),
                    "cwe": list(r.cwe),
                    "iso21434": list(r.iso21434_refs),
                    "unece": list(r.unece_refs),
                    "tags": list(r.tags),
                },
            })
            return idx

        results = []
        for f in findings:
            ridx = ensure_rule(f.rule)
            results.append({
                "ruleId": f.rule.rule_id,
                "ruleIndex": ridx,
                "level": self._sarif_level(_normalize_severity(f.rule.severity)),
                "message": {"text": f.rule.description},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": f.line_number},
                    }
                }],
                "properties": {
                    "confidence": round(float(f.confidence), 3),
                    "cwe": list(f.rule.cwe),
                    "iso21434": list(f.rule.iso21434_refs),
                    "hash": f.evidence.get("hash"),
                },
            })

        return {
            "version": "2.1.0",
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": self.SCANNER_NAME,
                        "version": self.SCANNER_VERSION,
                        "rules": sarif_rules,
                    }
                },
                "invocations": [{
                    "executionSuccessful": True,
                    "commandLine": f"{self.SCANNER_NAME} scan_id={scan_id}",
                    "startTimeUtc": _utc_now_iso(),
                }],
                "results": results,
                "properties": {
                    "project": {
                        "name": getattr(project, "name", None),
                        "platform_type": getattr(project.platform_type, "value", str(project.platform_type)),
                    },
                    "scan_id": scan_id,
                }
            }]
        }

    def _sarif_level(self, severity: str) -> str:
        if severity == "critical":
            return "error"
        if severity == "high":
            return "error"
        if severity == "medium":
            return "warning"
        if severity == "low":
            return "note"
        return "note"

    def _iso21434_evidence_report(self, project: Project, findings: List[Finding], scan_id: str) -> Dict[str, Any]:
        """
        Audit-ready mapping view: clause/theme -> findings -> evidence hashes.
        Because ISO/SAE 21434 clause references vary, we store 'refs' (themes/clauses) used in audits.
        """
        buckets: Dict[str, List[Dict[str, Any]]] = {}
        for f in findings:
            refs = f.rule.iso21434_refs or ("ISO21434:SecureCoding",)
            for ref in refs:
                buckets.setdefault(ref, []).append({
                    "rule_id": f.rule.rule_id,
                    "rule_name": f.rule.name,
                    "severity": _normalize_severity(f.rule.severity),
                    "file_path": f.file_path,
                    "line_number": f.line_number,
                    "confidence": round(float(f.confidence), 3),
                    "cwe": list(f.rule.cwe),
                    "evidence_hash": f.evidence.get("hash"),
                })

        return {
            "scan_id": scan_id,
            "scanner": self.SCANNER_NAME,
            "scanner_version": self.SCANNER_VERSION,
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform_type": getattr(project.platform_type, "value", str(project.platform_type)),
            },
            "generated_at_utc": _utc_now_iso(),
            "iso21434_mapping": buckets,
            "notes": [
                "ISO/SAE 21434 clause references may vary by edition and organizational mapping. "
                "This report provides audit-ready traceability from findings to ISO21434 reference themes/clauses used in evidence packs.",
                "Include this output with your cybersecurity case / verification records and your TARA traceability.",
            ],
        }
