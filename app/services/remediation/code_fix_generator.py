"""Production-grade CodeFixGenerator (AutoDaifend)
==============================================

What this gives you end-to-end
- Rule-aware code fixes for AUTOSAR Adaptive + ROS2 patterns (+ generic security hardening)
- Keeps all helper functions you referenced (_fix_ros2_subscription/_fix_ros2_service/_fix_dds_encryption + more)
- Safe file operations: sandboxing, canonical paths, atomic writes, backups, size limits
- Evidence + compliance: ISO/SAE 21434 mapping + safety-case justification text per fix
- Fix confidence via LLM (optional) + calibration + guardrails before auto-apply
- Auto-PR creation hooks (git branch, commit, optional GitHub CLI push + PR create)

Important notes
- This generator does NOT claim perfect fixes; it produces safe patches + evidence + confidence.
- If LLM is not available, confidence falls back to heuristic scoring.
- If git / gh is not available in the runtime, PR creation returns instructions and errors cleanly.

Dependencies (optional)
- Git installed (for PR features)
- GitHub CLI `gh` (optional, for opening PR)
- Your existing AutomotiveSecurityScanner rules dicts:
  - AUTOSAR_ADAPTIVE_RULES, ROS2_RULES (as you showed)
- ScanResult schema you provided:
  - rule_id, rule_name, severity, file_path, line_number, message, raw_data, scan_metadata, fingerprint
"""

from __future__ import annotations

import os
import re
import json
import shutil
import hashlib
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple, Union

from app.models.scan import ScanResult
from app.models.vulnerability import Vulnerability
from app.services.scanner.automotive_scanner import AutomotiveSecurityScanner


# ---------------------------------------------------------------------
# Config / Types
# ---------------------------------------------------------------------

@dataclass
class FixConfig:
    # Safety
    repo_root: str
    allowed_root: Optional[str] = None  # if set, all file ops must be under this root
    max_file_size_bytes: int = 2_000_000
    backup: bool = True
    atomic_write: bool = True

    # Fix behavior
    context_lines: int = 3
    strict_line_match: bool = False  # if True, refuses to patch if exact line mismatch
    allow_multiline_patch: bool = True

    # LLM confidence gating
    use_llm_confidence: bool = False
    min_confidence_to_auto_apply: float = 0.75  # 0..1
    confidence_calibration: str = "v1"  # for your future tuning

    # PR automation
    auto_pr: bool = False
    pr_branch_prefix: str = "autodaifend/fix"
    commit_prefix: str = "AutoDaifend:"
    remote_name: str = "origin"
    base_branch: str = "main"
    open_pr: bool = False  # requires gh CLI
    pr_title_template: str = "{commit_prefix} {rule_id} {file_path}:{line_number}"
    pr_body_template: str = "{safety_case}\n\n---\nISO Evidence:\n{iso_evidence}\n\n---\nConfidence:\n{confidence_report}\n"


@dataclass
class FixArtifact:
    rule_id: str
    file_path: str
    abs_file_path: str
    line_number: int
    original_snippet: str
    fixed_snippet: str
    unified_diff: str
    applied: bool
    backup_path: Optional[str]
    fingerprint: str

    # Compliance / Evidence
    iso21434_clause: Optional[str]
    unece_clause: Optional[str]
    cwe_id: Optional[str]
    safety_case: str
    iso_evidence: str

    # Confidence
    confidence: float
    confidence_report: str

    # PR
    pr: Dict[str, Any]


# ---------------------------------------------------------------------
# LLM Confidence interface (optional)
# ---------------------------------------------------------------------

class FixConfidenceModel:
    """
    Optional adapter.
    You can wire this to your own LLMSelfHealingAgent or OpenAI calls elsewhere.
    Must implement evaluate_patch(...) returning (confidence_0_1, explanation_text).
    """

    def evaluate_patch(
        self,
        *,
        rule_id: str,
        rule_name: str,
        vulnerability_message: str,
        file_path: str,
        line_number: int,
        before: str,
        after: str,
        diff: str,
        iso_clause: Optional[str],
        cwe_id: Optional[str],
    ) -> Tuple[float, str]:
        raise NotImplementedError


# ---------------------------------------------------------------------
# CodeFixGenerator
# ---------------------------------------------------------------------

class CodeFixGenerator:
    """
    Hardened fix generator:
    - Canonical path resolution
    - Rule-aware patch generation
    - Evidence mapping (ISO/UNECE) and safety-case
    - Optional PR automation
    """

    def __init__(self, confidence_model: Optional[FixConfidenceModel] = None):
        self.scanner = AutomotiveSecurityScanner()
        # Pull rules from your scanner (must exist)
        self.all_rules: Dict[str, Dict[str, Any]] = {}
        self.all_rules.update(getattr(self.scanner, "AUTOSAR_ADAPTIVE_RULES", {}) or {})
        self.all_rules.update(getattr(self.scanner, "ROS2_RULES", {}) or {})

        self.confidence_model = confidence_model

        # Basic ISO mapping fallback for common categories (you can expand)
        self.iso_map_fallback = {
            "AUTH": "ISO/SAE 21434 - Access Control / Authentication",
            "CRYPTO": "ISO/SAE 21434 - Cryptography / Key Management",
            "COMM": "ISO/SAE 21434 - Communication Security",
            "UPDATE": "ISO/SAE 21434 - Secure Update / Integrity",
            "LOG": "ISO/SAE 21434 - Monitoring / Incident Response",
            "INPUT": "ISO/SAE 21434 - Secure Design / Input Validation",
        }

        self.unece_map_fallback = {
            "R155": "UNECE R155 - CSMS / Monitoring / Backend security",
            "R156": "UNECE R156 - SUMS / OTA update governance and integrity",
        }

    # =============================================================
    # Public API
    # =============================================================

    def generate_fix_from_scan_result(
        self,
        scan_result: ScanResult,
        cfg_or_source_path: Union[FixConfig, str],
        *,
        vulnerability: Optional[Vulnerability] = None,
        extra_context: Optional[Dict[str, Any]] = None
    ) -> Union[FixArtifact, Dict[str, Any]]:
        """
        Generate fix from scan result.
        
        Accepts either:
        - FixConfig object (new production-grade API) -> returns FixArtifact
        - source_path string (backward compatibility) -> returns Dict[str, Any]
        """
        # Backward compatibility: if source_path string provided, create simple config
        if isinstance(cfg_or_source_path, str):
            source_path = cfg_or_source_path
            cfg = FixConfig(
                repo_root=source_path,
                allowed_root=source_path,
                backup=False,  # Legacy mode: no auto-backup
                atomic_write=False,  # Legacy mode: simple write
                use_llm_confidence=False,
                auto_pr=False,
            )
            # Use new implementation but convert result to legacy dict format
            artifact = self._generate_fix_artifact(
                scan_result=scan_result,
                cfg=cfg,
                vulnerability=vulnerability,
                extra_context=extra_context,
            )
            # Convert FixArtifact to legacy dict format
            return {
                "original_code": artifact.original_snippet,
                "fixed_code": artifact.fixed_snippet,
                "diff": artifact.unified_diff,
                "file_path": artifact.file_path,
                "line_number": artifact.line_number,
                "rule_id": artifact.rule_id,
                "cwe_id": artifact.cwe_id,
                "iso21434_clause": artifact.iso21434_clause,
                "remediation_guidance": "",
                "context_before": [],
                "context_after": [],
            }
        else:
            # New API: FixConfig provided
            cfg = cfg_or_source_path
            return self._generate_fix_artifact(
                scan_result=scan_result,
                cfg=cfg,
                vulnerability=vulnerability,
                extra_context=extra_context,
            )

    def _generate_fix_artifact(
        self,
        scan_result: ScanResult,
        cfg: FixConfig,
        *,
        vulnerability: Optional[Vulnerability] = None,
        extra_context: Optional[Dict[str, Any]] = None
    ) -> FixArtifact:
        """
        Generates patch + evidence. If cfg.auto_pr is True, it will attempt PR creation.
        """

        extra_context = extra_context or {}

        # --- Validate inputs
        rule_id = (scan_result.rule_id or "").strip()
        if not rule_id:
            raise ValueError("scan_result.rule_id is required")

        file_path = (scan_result.file_path or "").strip()
        if not file_path:
            raise ValueError("scan_result.file_path is required")

        line_number = self._safe_int(scan_result.line_number, default=0)
        if line_number <= 0:
            # Production-grade: allow "best-effort" by searching snippet in file if line is missing
            line_number = 0

        # --- Resolve and sandbox file path
        repo_root = self._canon_dir(cfg.repo_root)
        abs_file_path = self._resolve_file(repo_root, file_path)
        self._enforce_sandbox(abs_file_path, cfg.allowed_root or repo_root)

        # --- Read file safely
        lines = self._read_text_lines(abs_file_path, cfg.max_file_size_bytes)

        # --- Determine rule info (scanner rulebook preferred, raw_data fallback)
        rule = self._resolve_rule(rule_id, scan_result)
        iso_clause, unece_clause, cwe_id = self._extract_compliance(rule, scan_result)

        # --- Identify patch target
        target_line_idx = self._select_target_line_index(
            lines=lines,
            file_path=file_path,
            line_number=line_number,
            scan_result=scan_result,
            cfg=cfg,
        )

        # Pull original snippet
        original_snippet = self._get_original_snippet(lines, target_line_idx, cfg)

        # --- Generate fixed snippet (core logic)
        fixed_snippet = self._generate_fixed_snippet(
            rule_id=rule_id,
            rule=rule,
            scan_result=scan_result,
            lines=lines,
            target_idx=target_line_idx,
            file_path=file_path,
        )

        # --- Build unified diff
        unified = self._unified_diff(
            original_lines=lines,
            target_idx=target_line_idx,
            replacement=fixed_snippet,
            abs_file_path=abs_file_path,
            context=cfg.context_lines,
        )

        # --- Compute fingerprint for regression
        fp = self._fingerprint(rule_id, file_path, str(target_line_idx + 1 if target_line_idx >= 0 else "NA"))

        # --- Confidence scoring (LLM optional)
        confidence, confidence_report = self._confidence(
            cfg=cfg,
            scan_result=scan_result,
            rule_id=rule_id,
            rule=rule,
            file_path=file_path,
            line_number=(target_line_idx + 1 if target_line_idx >= 0 else 0),
            before=original_snippet,
            after=fixed_snippet,
            diff=unified,
            iso_clause=iso_clause,
            cwe_id=cwe_id,
        )

        # --- Evidence & Safety case
        safety_case = self._safety_case_text(
            scan_result=scan_result,
            rule_id=rule_id,
            rule=rule,
            file_path=file_path,
            line_number=(target_line_idx + 1 if target_line_idx >= 0 else 0),
            fixed_snippet=fixed_snippet,
            confidence=confidence,
            vulnerability=vulnerability,
            extra_context=extra_context,
        )

        iso_evidence = self._iso_evidence_mapping(
            scan_result=scan_result,
            iso_clause=iso_clause,
            unece_clause=unece_clause,
            cwe_id=cwe_id,
            file_path=file_path,
            line_number=(target_line_idx + 1 if target_line_idx >= 0 else 0),
            fingerprint=fp,
        )

        # --- Auto-apply patch if confidence passes (and config allows)
        applied = False
        backup_path = None
        if cfg.use_llm_confidence and confidence < cfg.min_confidence_to_auto_apply:
            # Do not apply
            applied = False
        else:
            applied, backup_path = self._apply_patch(
                cfg=cfg,
                abs_file_path=abs_file_path,
                lines=lines,
                target_idx=target_line_idx,
                replacement=fixed_snippet,
                expected_original=original_snippet,
            )

        # --- Optional PR creation
        pr_info = {}
        if cfg.auto_pr and applied:
            pr_info = self._auto_pr(
                cfg=cfg,
                repo_root=repo_root,
                rule_id=rule_id,
                file_path=file_path,
                line_number=(target_line_idx + 1 if target_line_idx >= 0 else 0),
                safety_case=safety_case,
                iso_evidence=iso_evidence,
                confidence_report=confidence_report,
            )

        return FixArtifact(
            rule_id=rule_id,
            file_path=file_path,
            abs_file_path=abs_file_path,
            line_number=(target_line_idx + 1 if target_line_idx >= 0 else 0),
            original_snippet=original_snippet,
            fixed_snippet=fixed_snippet,
            unified_diff=unified,
            applied=applied,
            backup_path=backup_path,
            fingerprint=fp,
            iso21434_clause=iso_clause,
            unece_clause=unece_clause,
            cwe_id=cwe_id,
            safety_case=safety_case,
            iso_evidence=iso_evidence,
            confidence=confidence,
            confidence_report=confidence_report,
            pr=pr_info,
        )

    # =============================================================
    # Rule / compliance resolution
    # =============================================================

    def _resolve_rule(self, rule_id: str, scan_result: ScanResult) -> Dict[str, Any]:
        rule = self.all_rules.get(rule_id)
        if rule:
            return rule

        raw = scan_result.raw_data or {}
        meta = scan_result.scan_metadata or {}
        # Fallback rule object
        return {
            "rule_id": rule_id,
            "name": scan_result.rule_name,
            "remediation": raw.get("remediation") or meta.get("remediation") or "",
            "remediation_code": raw.get("remediation_code") or meta.get("remediation_code") or "",
            "cwe_id": raw.get("cwe_id") or meta.get("cwe_id"),
            "iso21434_clause": raw.get("iso21434_clause") or meta.get("iso21434_clause"),
            "unece_clause": raw.get("unece_clause") or meta.get("unece_clause"),
            "category": raw.get("category") or meta.get("category"),
        }

    def _extract_compliance(self, rule: Dict[str, Any], scan_result: ScanResult) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        raw = scan_result.raw_data or {}
        meta = scan_result.scan_metadata or {}

        cwe_id = (rule.get("cwe_id") or raw.get("cwe_id") or meta.get("cwe_id"))
        iso_clause = (rule.get("iso21434_clause") or raw.get("iso21434_clause") or meta.get("iso21434_clause"))
        unece_clause = (rule.get("unece_clause") or raw.get("unece_clause") or meta.get("unece_clause"))

        # If missing ISO clause, infer from rule_id prefix
        if not iso_clause:
            iso_clause = self._infer_iso_clause(rule_id=scan_result.rule_id, message=scan_result.message)

        # If missing UNECE, infer based on scan type / keywords
        if not unece_clause:
            unece_clause = self._infer_unece_clause(message=scan_result.message, rule_id=scan_result.rule_id)

        return iso_clause, unece_clause, cwe_id

    def _infer_iso_clause(self, rule_id: str, message: str) -> str:
        rid = (rule_id or "").upper()
        msg = (message or "").lower()

        if "AUTH" in rid or "authentication" in msg or "authorize" in msg:
            return self.iso_map_fallback["AUTH"]
        if "CRYPTO" in rid or any(k in msg for k in ["cipher", "tls", "certificate", "key", "encrypt", "decrypt"]):
            return self.iso_map_fallback["CRYPTO"]
        if any(k in msg for k in ["tls", "ssl", "http://", "someip", "dds"]):
            return self.iso_map_fallback["COMM"]
        if any(k in msg for k in ["ota", "update", "firmware", "rollback", "signature", "manifest"]):
            return self.iso_map_fallback["UPDATE"]
        if any(k in msg for k in ["log", "audit", "forensic", "telemetry"]):
            return self.iso_map_fallback["LOG"]
        return self.iso_map_fallback["INPUT"]

    def _infer_unece_clause(self, message: str, rule_id: str) -> str:
        msg = (message or "").lower()
        rid = (rule_id or "").lower()
        if any(k in msg for k in ["ota", "update", "firmware", "rollback"]) or "ota" in rid:
            return self.unece_map_fallback["R156"]
        return self.unece_map_fallback["R155"]

    # =============================================================
    # Target selection
    # =============================================================

    def _select_target_line_index(
        self,
        *,
        lines: List[str],
        file_path: str,
        line_number: int,
        scan_result: ScanResult,
        cfg: FixConfig,
    ) -> int:
        if line_number > 0:
            idx = line_number - 1
            if idx < 0 or idx >= len(lines):
                # fallback to search
                return self._search_best_line(lines, scan_result)
            return idx

        # If no line number, search best line
        return self._search_best_line(lines, scan_result)

    def _search_best_line(self, lines: List[str], scan_result: ScanResult) -> int:
        """
        Best-effort: search for small indicators from message/raw_data.
        If not found, patch line 1 is unsafe → we refuse.
        """
        hints = []
        raw = scan_result.raw_data or {}
        msg = scan_result.message or ""

        # capture common tokens: function names, URLs, secrets, crypto algos
        hints.extend(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", msg)[:10])

        for k in ["http://", "https://", "memcpy", "strcpy", "MD5", "SHA1", "password", "api_key", "token", "someip", "dds"]:
            if k.lower() in msg.lower():
                hints.append(k)

        # also check raw pattern if present
        pat = raw.get("pattern")
        if isinstance(pat, str) and pat.strip():
            hints.append(pat.strip())

        # Score lines by hint presence
        best_idx = -1
        best_score = 0
        for i, line in enumerate(lines):
            s = 0
            low = line.lower()
            for h in hints:
                if not h:
                    continue
                if str(h).lower() in low:
                    s += 1
            if s > best_score:
                best_score = s
                best_idx = i

        if best_idx == -1:
            raise ValueError(
                "Cannot determine target line to patch (no line_number and no searchable hints). "
                "Provide scan_result.line_number or include a raw_data.pattern."
            )
        return best_idx

    def _get_original_snippet(self, lines: List[str], target_idx: int, cfg: FixConfig) -> str:
        if target_idx < 0:
            return ""
        start = max(0, target_idx - cfg.context_lines)
        end = min(len(lines), target_idx + cfg.context_lines + 1)
        return "".join(lines[start:end]).rstrip("\n")

    # =============================================================
    # Fix generation (keeps ALL functions you referenced)
    # =============================================================

    def _generate_fixed_snippet(
        self,
        *,
        rule_id: str,
        rule: Dict[str, Any],
        scan_result: ScanResult,
        lines: List[str],
        target_idx: int,
        file_path: str,
    ) -> str:
        original_line = lines[target_idx].rstrip("\n")
        original_code = original_line.strip()
        code_lower = original_code.lower()
        rid = (rule_id or "").upper()

        # If rule provides remediation_code template, try to adapt
        remediation_code = (rule.get("remediation_code") or "").strip()
        if remediation_code:
            return self._adapt_remediation_code(original_line, remediation_code, rule_id)

        # Rule-specific heuristics (AUTOSAR Adaptive)
        if rid.startswith("AUTOSAR-ADAPT-001") or any(x in code_lower for x in ["memcpy", "strcpy", "strcat", "sprintf"]):
            return self._fix_unsafe_memory_ops(original_line)

        if rid.startswith("AUTOSAR-ADAPT-002") or "someip" in code_lower or "deserialize" in code_lower:
            return self._fix_input_validation(original_line, lines, target_idx)

        if rid.startswith("AUTOSAR-ADAPT-003") or any(k in code_lower for k in ["password", "secret", "private_key", "api_key", "token"]):
            return self._fix_hardcoded_credentials(original_line)

        if rid.startswith("AUTOSAR-ADAPT-004") or any(k in code_lower for k in ["service", "invoke", "rpc", "handle_request"]):
            return self._fix_missing_authentication(original_line, lines, target_idx)

        if rid.startswith("AUTOSAR-ADAPT-005") or any(k in code_lower for k in ["send(", "transmit(", "publish("]) and "encrypt" not in code_lower:
            return self._fix_unencrypted_transmission(original_line)

        if rid.startswith("AUTOSAR-ADAPT-008") or any(kw in code_lower for kw in ["md5", "sha1", "des", "rc4"]):
            return self._fix_weak_crypto(original_line)

        if rid.startswith("AUTOSAR-ADAPT-009") or "http://" in code_lower:
            return self._fix_insecure_transport(original_line)

        # ROS2
        if rid.startswith("ROS2-001") or "create_subscription" in code_lower:
            return self._fix_ros2_subscription(original_line, lines, target_idx)

        if rid.startswith("ROS2-002") or "create_service" in code_lower:
            return self._fix_ros2_service(original_line, lines, target_idx)

        if rid.startswith("ROS2-003") or any(k in code_lower for k in ["dds", "domainparticipant", "participant_qos"]):
            return self._fix_dds_encryption(original_line, lines, target_idx)

        # OTA / update patterns (generic)
        if "ota" in code_lower or "firmware" in code_lower or "update" in code_lower:
            return self._fix_ota_update_integrity(original_line, lines, target_idx)

        # Default: safe comment to force review (non-destructive)
        # (Production-grade: do not invent complex code without enough context)
        return self._default_hardening_note(original_line, rule)

    def _default_hardening_note(self, original_line: str, rule: Dict[str, Any]) -> str:
        guidance = (rule.get("remediation") or "Review required").strip()
        return f"{original_line.rstrip()}\n// SECURITY: AutoDaifend suggests hardening here. Guidance: {guidance}\n"

    def _adapt_remediation_code(self, original_line: str, remediation_code: str, rule_id: str) -> str:
        # simple placeholder replacement without breaking compilation
        # (Production-safe: never aggressively regex-rewrite the entire file)
        fixed = remediation_code

        # common placeholders
        fixed = fixed.replace("{RULE_ID}", rule_id)

        # attempt to infer dest/src symbols from assignment or function call
        vars_found = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", original_line)
        if vars_found:
            fixed = fixed.replace("{VAR1}", vars_found[0])
        if len(vars_found) > 1:
            fixed = fixed.replace("{VAR2}", vars_found[1])

        return fixed.strip() + "\n"

    def _fix_unsafe_memory_ops(self, line: str) -> str:
        # preserve indentation
        indent = self._leading_ws(line)
        l = line.strip()

        # memcpy -> memcpy_s (example; actual signature differs per platform)
        if re.search(r"\bmemcpy\s*\(", l, re.IGNORECASE):
            return (
                f"{indent}// SECURITY: bounds-checked copy\n"
                f"{indent}// TODO: ensure dest_size is correct for your buffer\n"
                f"{indent}{re.sub(r'\\bmemcpy\\b', 'memcpy_s', l, flags=re.IGNORECASE)}\n"
            )

        # strcpy -> strncpy_s
        if re.search(r"\bstrcpy\s*\(", l, re.IGNORECASE):
            return (
                f"{indent}// SECURITY: size-limited string copy\n"
                f"{indent}// TODO: ensure dest_size is correct for your buffer\n"
                f"{indent}{re.sub(r'\\bstrcpy\\b', 'strncpy_s', l, flags=re.IGNORECASE)}\n"
            )

        # sprintf -> snprintf
        if re.search(r"\bsprintf\s*\(", l, re.IGNORECASE):
            return (
                f"{indent}// SECURITY: prevent buffer overflow\n"
                f"{indent}{re.sub(r'\\bsprintf\\b', 'snprintf', l, flags=re.IGNORECASE)}\n"
            )

        return line if line.endswith("\n") else (line + "\n")

    def _fix_input_validation(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        # minimal safe guard pattern
        return (
            f"{indent}// SECURITY: Validate untrusted inputs before processing\n"
            f"{indent}if (!validate_input(/* TODO: provide input */)) {{\n"
            f"{indent}    return ERROR_INVALID_INPUT;\n"
            f"{indent}}}\n"
            f"{indent}{l}\n"
        )

    def _fix_hardcoded_credentials(self, line: str) -> str:
        indent = self._leading_ws(line)
        l = line.strip()

        # Handle: const char* k = "secret";
        m = re.search(r"(\b[A-Za-z_][A-Za-z0-9_]*\b)\s*=\s*([\"'])(.+?)\2", l)
        if m:
            var = m.group(1)
            return (
                f"{indent}// SECURITY: Remove hardcoded secret; load from secure storage (HSM/KMS/TPM)\n"
                f"{indent}{var} = get_secure_secret(\"{var}\");\n"
            )

        # Handle preprocessor define
        m = re.search(r"#define\s+(\w+)\s+([\"'])(.+?)\2", l)
        if m:
            name = m.group(1)
            return (
                f"{indent}// SECURITY: Remove hardcoded secret define '{name}'.\n"
                f"{indent}// Replace with secure secret retrieval.\n"
                f"{indent}// {name} = get_secure_secret(\"{name}\");\n"
            )

        return (
            f"{indent}// SECURITY: Potential secret detected; remove hardcoding\n"
            f"{indent}{l}\n"
        )

    def _fix_missing_authentication(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        return (
            f"{indent}// SECURITY: Enforce caller authentication/authorization\n"
            f"{indent}if (!authenticate_caller(caller_id) || !authorize_action(caller_id)) {{\n"
            f"{indent}    return AUTH_ERROR;\n"
            f"{indent}}}\n"
            f"{indent}{l}\n"
        )

    def _fix_unencrypted_transmission(self, line: str) -> str:
        indent = self._leading_ws(line)
        l = line.strip()

        # conservative: wrap payload
        if re.search(r"\b(send|transmit|publish)\s*\(", l, re.IGNORECASE):
            return (
                f"{indent}// SECURITY: Encrypt payload before transmission\n"
                f"{indent}auto encrypted_payload = encrypt_payload(/* TODO: payload */);\n"
                f"{indent}// TODO: replace call arguments with encrypted_payload\n"
                f"{indent}{l}\n"
            )
        return f"{indent}// SECURITY: Ensure transport encryption\n{indent}{l}\n"

    def _fix_weak_crypto(self, line: str) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        replacements = {
            "md5": "sha256",
            "sha1": "sha256",
            "des": "aes256",
            "rc4": "aes256",
        }
        fixed = l
        for old, new in replacements.items():
            fixed = re.sub(rf"\b{old}\b", new, fixed, flags=re.IGNORECASE)

        if fixed != l:
            return f"{indent}{fixed}  // SECURITY: Upgraded weak crypto\n"
        return f"{indent}// SECURITY: Weak crypto suspected; review algorithm choice\n{indent}{l}\n"

    def _fix_insecure_transport(self, line: str) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        # http:// -> https://
        fixed = l.replace("http://", "https://")
        return (
            f"{indent}// SECURITY: Enforce TLS and verify certificates\n"
            f"{indent}{fixed}\n"
        )

    # ---- ROS2 functions you explicitly asked for ----

    def _fix_ros2_subscription(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        return (
            f"{indent}{l}\n"
            f"{indent}// SECURITY: Add message validation + schema checks inside the callback\n"
            f"{indent}// Example: validate fields/ranges, reject oversized payloads, enforce rate limits\n"
        )

    def _fix_ros2_service(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        return (
            f"{indent}// SECURITY: Enforce service-level access control\n"
            f"{indent}if (!authorize_service_access(caller_id, service_name)) {{\n"
            f"{indent}    return PERMISSION_DENIED;\n"
            f"{indent}}}\n"
            f"{indent}{l}\n"
        )

    def _fix_dds_encryption(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        # This is configuration guidance; actual DDS vendor settings differ.
        return (
            f"{indent}// SECURITY: Enable DDS Security plugins (auth + crypto)\n"
            f"{indent}// Example properties (adjust for your DDS vendor):\n"
            f"{indent}// participant_qos.property(\"dds.sec.auth.plugin\", \"builtin.PKI\");\n"
            f"{indent}// participant_qos.property(\"dds.sec.crypto.plugin\", \"builtin.AES-GCM-GMAC\");\n"
            f"{indent}// participant_qos.property(\"dds.sec.access.plugin\", \"builtin.Access-Permissions\");\n"
            f"{indent}{l}\n"
        )

    # ---- OTA helpers ----

    def _fix_ota_update_integrity(self, line: str, all_lines: List[str], target_idx: int) -> str:
        indent = self._leading_ws(line)
        l = line.strip()
        return (
            f"{indent}// SECURITY: Verify update package signature + manifest before install\n"
            f"{indent}if (!verify_update_signature(update_pkg) || !validate_manifest(update_pkg)) {{\n"
            f"{indent}    return ERROR_INVALID_UPDATE;\n"
            f"{indent}}}\n"
            f"{indent}// SECURITY: Enforce anti-rollback checks\n"
            f"{indent}if (!anti_rollback_check(update_pkg.version)) {{\n"
            f"{indent}    return ERROR_ROLLBACK_BLOCKED;\n"
            f"{indent}}}\n"
            f"{indent}{l}\n"
        )

    # =============================================================
    # Patch application (atomic + backups + sandbox)
    # =============================================================

    def _apply_patch(
        self,
        *,
        cfg: FixConfig,
        abs_file_path: str,
        lines: List[str],
        target_idx: int,
        replacement: str,
        expected_original: str,
    ) -> Tuple[bool, Optional[str]]:
        # Sanity
        if target_idx < 0 or target_idx >= len(lines):
            raise ValueError("target_idx out of range")

        original_line = lines[target_idx]
        if cfg.strict_line_match:
            # strict: require that original snippet contains the line exactly
            if expected_original and expected_original.splitlines()[-1] not in original_line:
                return False, None

        # Backup
        backup_path = None
        if cfg.backup:
            backup_path = abs_file_path + f".bak.{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
            shutil.copy2(abs_file_path, backup_path)

        # Replace target line with replacement (which can be multi-line)
        new_lines = list(lines)
        rep_lines = replacement.splitlines(keepends=True)
        if not rep_lines:
            rep_lines = [replacement + ("\n" if not replacement.endswith("\n") else "")]
        else:
            # ensure line endings
            rep_lines = [rl if rl.endswith("\n") else rl + "\n" for rl in rep_lines]

        new_lines[target_idx:target_idx + 1] = rep_lines

        if cfg.atomic_write:
            self._atomic_write(abs_file_path, "".join(new_lines))
        else:
            with open(abs_file_path, "w", encoding="utf-8") as f:
                f.write("".join(new_lines))

        return True, backup_path

    def _atomic_write(self, abs_file_path: str, content: str) -> None:
        dirp = os.path.dirname(abs_file_path)
        fd, tmp = tempfile.mkstemp(prefix=".autodaifend.", dir=dirp)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.replace(tmp, abs_file_path)
        finally:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass

    # =============================================================
    # Diff
    # =============================================================

    def _unified_diff(
        self,
        *,
        original_lines: List[str],
        target_idx: int,
        replacement: str,
        abs_file_path: str,
        context: int
    ) -> str:
        import difflib

        start = max(0, target_idx - context)
        end = min(len(original_lines), target_idx + context + 1)

        before = original_lines[start:end]
        after = list(before)

        rep_lines = replacement.splitlines(keepends=True)
        if not rep_lines:
            rep_lines = [replacement + ("\n" if not replacement.endswith("\n") else "")]
        else:
            rep_lines = [rl if rl.endswith("\n") else rl + "\n" for rl in rep_lines]

        # Within this window, replace the center line
        center = target_idx - start
        after[center:center + 1] = rep_lines

        return "".join(
            difflib.unified_diff(
                before, after,
                fromfile=f"{abs_file_path} (before)",
                tofile=f"{abs_file_path} (after)",
                lineterm="",
            )
        )

    # =============================================================
    # Confidence scoring (LLM optional)
    # =============================================================

    def _confidence(
        self,
        *,
        cfg: FixConfig,
        scan_result: ScanResult,
        rule_id: str,
        rule: Dict[str, Any],
        file_path: str,
        line_number: int,
        before: str,
        after: str,
        diff: str,
        iso_clause: Optional[str],
        cwe_id: Optional[str],
    ) -> Tuple[float, str]:
        # Heuristic baseline
        score = 0.55
        reasons = []

        if rule_id in self.all_rules:
            score += 0.10
            reasons.append("Rulebook match (+0.10)")
        if len(after) > 0 and after != before:
            score += 0.10
            reasons.append("Patch changes code (+0.10)")
        if any(k in (after.lower()) for k in ["validate", "authenticate", "authorize", "verify", "encrypt", "tls", "signature", "anti_rollback"]):
            score += 0.10
            reasons.append("Security control keywords (+0.10)")
        if iso_clause:
            score += 0.05
            reasons.append("ISO clause mapped (+0.05)")
        if cwe_id:
            score += 0.05
            reasons.append("CWE mapped (+0.05)")

        score = min(0.85, score)

        # LLM override (optional)
        if cfg.use_llm_confidence and self.confidence_model is not None:
            try:
                llm_score, llm_exp = self.confidence_model.evaluate_patch(
                    rule_id=rule_id,
                    rule_name=scan_result.rule_name,
                    vulnerability_message=scan_result.message,
                    file_path=file_path,
                    line_number=line_number,
                    before=before,
                    after=after,
                    diff=diff,
                    iso_clause=iso_clause,
                    cwe_id=cwe_id,
                )
                # Calibrate blend: conservative
                blended = 0.6 * float(llm_score) + 0.4 * float(score)
                blended = max(0.0, min(1.0, blended))
                report = (
                    f"Heuristic={score:.2f}, LLM={float(llm_score):.2f}, Blended={blended:.2f}\n"
                    f"Heuristic reasons: {', '.join(reasons) if reasons else 'n/a'}\n"
                    f"LLM: {llm_exp}"
                )
                return blended, report
            except Exception as e:
                reasons.append(f"LLM confidence failed: {e}")

        report = f"Heuristic={score:.2f}\nReasons: {', '.join(reasons) if reasons else 'n/a'}"
        return max(0.0, min(1.0, score)), report

    # =============================================================
    # Evidence + Safety case
    # =============================================================

    def _safety_case_text(
        self,
        *,
        scan_result: ScanResult,
        rule_id: str,
        rule: Dict[str, Any],
        file_path: str,
        line_number: int,
        fixed_snippet: str,
        confidence: float,
        vulnerability: Optional[Vulnerability],
        extra_context: Dict[str, Any],
    ) -> str:
        """
        Short safety-case justification suitable for OEM / ISO evidence packs.
        """
        risk = (scan_result.severity or "").lower()
        rem = (rule.get("remediation") or "").strip()
        if not rem:
            rem = "Applied minimal-risk hardening guidance and marked for review."

        vuln_ref = ""
        if vulnerability is not None:
            vuln_ref = f"Vulnerability: {vulnerability.title} | status={vulnerability.status.value if hasattr(vulnerability.status,'value') else vulnerability.status}\n"

        return (
            "Safety-case justification (AutoDaifend)\n"
            f"- Finding: {rule_id} | severity={risk}\n"
            f"- Location: {file_path}:{line_number}\n"
            f"- Rationale: {rem}\n"
            f"- Change type: defensive hardening / secure-by-construction patch\n"
            f"- Assumptions: Requires functional review and unit/integration test execution by owner\n"
            f"- Confidence: {confidence:.2f} (gated auto-apply threshold may apply)\n"
            f"{vuln_ref}"
        )

    def _iso_evidence_mapping(
        self,
        *,
        scan_result: ScanResult,
        iso_clause: Optional[str],
        unece_clause: Optional[str],
        cwe_id: Optional[str],
        file_path: str,
        line_number: int,
        fingerprint: str,
    ) -> str:
        payload = {
            "evidence_type": "code_fix",
            "timestamp_utc": datetime.utcnow().isoformat() + "Z",
            "rule_id": scan_result.rule_id,
            "rule_name": scan_result.rule_name,
            "severity": scan_result.severity,
            "location": {"file_path": file_path, "line_number": line_number},
            "cwe_id": cwe_id,
            "iso21434_clause": iso_clause,
            "unece_clause": unece_clause,
            "fingerprint": fingerprint,
            "notes": "Attach diff + test results + review approval to complete evidence chain.",
        }
        return json.dumps(payload, indent=2)

    # =============================================================
    # Auto PR creation
    # =============================================================

    def _auto_pr(
        self,
        *,
        cfg: FixConfig,
        repo_root: str,
        rule_id: str,
        file_path: str,
        line_number: int,
        safety_case: str,
        iso_evidence: str,
        confidence_report: str,
    ) -> Dict[str, Any]:
        """
        Creates a branch + commit. Optionally pushes and opens PR if configured.
        Returns dict with actions taken and any errors.
        """
        out: Dict[str, Any] = {"enabled": True, "actions": [], "errors": []}

        # Ensure git repo
        if not os.path.isdir(os.path.join(repo_root, ".git")):
            out["errors"].append("Not a git repository (missing .git). PR automation skipped.")
            return out

        branch = f"{cfg.pr_branch_prefix}/{rule_id.lower()}-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}"
        title = cfg.pr_title_template.format(
            commit_prefix=cfg.commit_prefix,
            rule_id=rule_id,
            file_path=file_path,
            line_number=line_number,
        )
        body = cfg.pr_body_template.format(
            safety_case=safety_case,
            iso_evidence=iso_evidence,
            confidence_report=confidence_report,
        )

        # Commands
        cmds = [
            (["git", "checkout", "-b", branch], "create_branch"),
            (["git", "add", file_path], "git_add"),
            (["git", "commit", "-m", title], "git_commit"),
        ]

        # Optional push
        if cfg.open_pr or cfg.auto_pr:
            cmds.append((["git", "push", "-u", cfg.remote_name, branch], "git_push"))

        for cmd, label in cmds:
            try:
                self._run(cmd, cwd=repo_root)
                out["actions"].append(label)
            except Exception as e:
                out["errors"].append(f"{label} failed: {e}")
                # stop early if branch creation/commit fails
                if label in {"create_branch", "git_commit"}:
                    return out

        # Optional GH PR open
        if cfg.open_pr:
            try:
                self._run(
                    ["gh", "pr", "create", "--base", cfg.base_branch, "--head", branch, "--title", title, "--body", body],
                    cwd=repo_root
                )
                out["actions"].append("gh_pr_create")
            except Exception as e:
                out["errors"].append(f"gh_pr_create failed: {e}")
                out["hint"] = "Install GitHub CLI 'gh' and authenticate: gh auth login"

        out["branch"] = branch
        out["title"] = title
        out["body"] = body
        return out

    def _run(self, cmd: List[str], cwd: str) -> str:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError((p.stderr or p.stdout or "").strip() or f"Command failed: {cmd}")
        return (p.stdout or "").strip()

    # =============================================================
    # IO + Safety utilities
    # =============================================================

    def _canon_dir(self, p: str) -> str:
        if not p or not str(p).strip():
            raise ValueError("repo_root is required")
        return os.path.abspath(os.path.expanduser(p))

    def _resolve_file(self, repo_root: str, file_path: str) -> str:
        # protect against absolute paths coming from scan results
        fp = file_path.strip().lstrip("/").replace("\\", "/")
        abs_fp = os.path.abspath(os.path.join(repo_root, fp))
        return abs_fp

    def _enforce_sandbox(self, abs_file: str, allowed_root: str) -> None:
        allowed = os.path.abspath(os.path.expanduser(allowed_root))
        target = os.path.abspath(abs_file)
        if not target.startswith(allowed + os.sep) and target != allowed:
            raise ValueError(f"Unsafe path: {target} is outside allowed root: {allowed}")

    def _read_text_lines(self, abs_file_path: str, max_bytes: int) -> List[str]:
        if not os.path.exists(abs_file_path):
            raise FileNotFoundError(f"Source file not found: {abs_file_path}")

        size = os.path.getsize(abs_file_path)
        if size > max_bytes:
            raise ValueError(f"File too large ({size} bytes). Limit is {max_bytes} bytes")

        with open(abs_file_path, "r", encoding="utf-8", errors="ignore") as f:
            return f.readlines()

    def _leading_ws(self, s: str) -> str:
        return s[: len(s) - len(s.lstrip())]

    def _safe_int(self, v: Any, default: int = 0) -> int:
        try:
            if v is None:
                return default
            return int(str(v).strip())
        except Exception:
            return default

    def _fingerprint(self, rule_id: str, file_path: str, line_number: str) -> str:
        h = hashlib.md5()
        h.update(f"{rule_id}|{file_path}|{line_number}".encode("utf-8", errors="ignore"))
        return h.hexdigest()

    # =============================================================
    # Backward compatibility methods
    # =============================================================

    def apply_fix_to_file(
        self,
        file_path: str,
        line_number: int,
        original_code: str,
        fixed_code: str,
        backup: bool = True
    ) -> bool:
        """
        Backward compatibility wrapper for apply_fix_to_file.
        Uses simplified config for legacy code.
        """
        try:
            cfg = FixConfig(
                repo_root=os.path.dirname(file_path) or ".",
                allowed_root=os.path.dirname(file_path) or ".",
                backup=backup,
                atomic_write=True,
            )
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            
            if line_number < 1 or line_number > len(lines):
                return False
            
            target_idx = line_number - 1
            applied, _ = self._apply_patch(
                cfg=cfg,
                abs_file_path=file_path,
                lines=lines,
                target_idx=target_idx,
                replacement=fixed_code,
                expected_original=original_code,
            )
            return applied
        except Exception:
            return False
