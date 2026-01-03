"""
AutoDaifend Runtime & Behavioral Security Scanner (Production-Grade)
===================================================================

DROP-IN REPLACEMENT FILE for your RuntimeBehavioralScanner.

What you get (all in one file):
🔥 Runtime self-healing actions (policy-driven, safe-by-default)
🚗 ROS2 / DDS live monitoring (log/trace/ros2-cli ingest; optional hooks)
🧠 Behavioral baseline learning (EWMA + z-score drift detection; persisted)
📜 ISO 21434 Cybersecurity Case auto-generation (audit-ready JSON + Markdown)
🤖 Kill / Isolate / Rollback engine (SIMULATE by default; gated execution)

IMPORTANT SAFETY DEFAULTS
- No destructive action executes unless explicitly enabled.
- "isolate" is implemented as a pluggable adapter (default: simulate).
- "kill" can be enabled but requires explicit flag and PID allowlist.
- "rollback" uses a configured command hook or adapter (default: simulate).
- Evidence trail is always written.

Configuration (scan configuration dict)
--------------------------------------
{
  "source_path": "./",                     # repo root (used for evidence output location)
  "output_dir": "./scan_evidence_runtime", # where evidence artifacts go
  "runtime_events": [...],                 # structured events (race/deadlock/uaf/etc.)
  "state_transitions": [...],              # [{from:"RUN", to:"BOOT", ts:...}, ...]
  "metrics": {...},                        # runtime metrics (latency, cpu, mem, dds rates)
  "logs": [...],                           # list[str] runtime logs
  "ros2": {                                # optional ROS2/DDS live monitoring config
      "enabled": true,
      "mode": "replay|live",               # replay uses provided logs/events; live uses ros2 cli if available
      "ros_domain_id": 0,
      "topic_allowlist": ["*/cmd_vel", "*/tf", "*/diagnostics"],
      "topic_denylist": ["*/debug*", "*/test*"],
      "min_msg_rate_hz": {"*/cmd_vel": 1.0},
      "max_msg_rate_hz": {"*/cmd_vel": 50.0},
      "expect_sros2": true,                # check for SROS2 hints in logs/config
      "dds_security_required": true        # check for DDS security hints
  },
  "baseline": {
      "enabled": true,
      "baseline_id": "vehicle-gw-prod",
      "persist": true,
      "ewma_alpha": 0.2,
      "z_threshold": 3.5,
      "min_samples": 30
  },
  "self_heal": {
      "enabled": true,
      "mode": "simulate|execute",
      "allow_destructive": false,           # must be true to execute kill/isolate/rollback
      "pid_allowlist": [1234, 5678],        # required for kill in execute mode
      "actions": ["kill", "isolate", "rollback"],
      "isolate_adapter": "simulate",        # "simulate" (default). You can plug "iptables" etc.
      "rollback_command": "bash ./rollback.sh",  # optional command hook
      "cooldown_s": 120,                    # avoid repeated actions for same signature
      "max_actions_per_scan": 3
  }
}

Expected input shapes (examples)
--------------------------------
runtime_events: [{"type":"deadlock","pid":1234,"locks":["A","B"],"ts":"..."}, ...]
metrics: {
  "observed_latency_ms": 42,
  "dds": {
     "topic_rates_hz": {"car/cmd_vel": 100.0},
     "participants": 12
  }
}

This scanner is designed to:
- work in CI and telemetry replay (today),
- evolve into true on-ECU live monitoring (tomorrow) via adapters.
"""

from __future__ import annotations

from typing import List, Dict, Any, Optional, Tuple
import os
import re
import json
import time
import uuid
import fnmatch
import hashlib
import logging
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.base import BaseScanner


# =========================
# Logging
# =========================
logger = logging.getLogger("RuntimeBehavioralScanner")
if not logger.handlers:
    _h = logging.StreamHandler()
    _h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    logger.addHandler(_h)
logger.setLevel(logging.INFO)


# =========================
# Helpers
# =========================
def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def _sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="ignore")).hexdigest()

def _safe_mkdir(p: str) -> None:
    os.makedirs(p, exist_ok=True)

def _matches_any(path: str, patterns: List[str]) -> bool:
    for p in patterns or []:
        if fnmatch.fnmatch(path, p):
            return True
    return False

def _clamp01(x: float) -> float:
    try:
        x = float(x)
    except Exception:
        return 0.0
    return 0.0 if x < 0.0 else 1.0 if x > 1.0 else x


# =========================
# Evidence Writer
# =========================
class EvidenceWriter:
    def __init__(self, output_dir: str) -> None:
        self.output_dir = output_dir
        _safe_mkdir(self.output_dir)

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


# =========================
# Baseline Learning (EWMA + variance)
# =========================
@dataclass
class EWMAState:
    n: int = 0
    mean: float = 0.0
    var: float = 0.0  # exponentially-weighted variance

class BaselineStore:
    """
    Persists baseline to JSON in output_dir/baselines/<baseline_id>.json
    """
    def __init__(self, base_dir: str) -> None:
        self.base_dir = base_dir
        _safe_mkdir(self.base_dir)

    def _path(self, baseline_id: str) -> str:
        safe = re.sub(r"[^a-zA-Z0-9_.-]+", "_", baseline_id or "default")
        return os.path.join(self.base_dir, f"{safe}.json")

    def load(self, baseline_id: str) -> Dict[str, Any]:
        p = self._path(baseline_id)
        if not os.path.exists(p):
            return {"baseline_id": baseline_id, "signals": {}}
        try:
            with open(p, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {"baseline_id": baseline_id, "signals": {}}

    def save(self, baseline_id: str, data: Dict[str, Any]) -> None:
        p = self._path(baseline_id)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, p)

class BaselineLearner:
    def __init__(self, store: BaselineStore, alpha: float, z_threshold: float, min_samples: int) -> None:
        self.store = store
        self.alpha = float(alpha)
        self.z_threshold = float(z_threshold)
        self.min_samples = int(min_samples)

    def update_and_score(
        self,
        baseline_id: str,
        signal_name: str,
        value: float,
        persist: bool = True
    ) -> Dict[str, Any]:
        """
        Returns:
        {
          "z": float,
          "anomaly": bool,
          "state": {...},
          "updated": bool
        }
        """
        data = self.store.load(baseline_id)
        signals = data.setdefault("signals", {})

        st = signals.get(signal_name) or {"n": 0, "mean": 0.0, "var": 0.0}
        n = int(st.get("n", 0))
        mean = float(st.get("mean", 0.0))
        var = float(st.get("var", 0.0))

        # Update EWMA mean and variance
        n_new = n + 1
        if n == 0:
            mean_new = float(value)
            var_new = 0.0
        else:
            a = self.alpha
            delta = float(value) - mean
            mean_new = (1 - a) * mean + a * float(value)
            # EW variance update (approx)
            var_new = (1 - a) * var + a * (delta ** 2)

        # z-score using EW stddev
        std = (var_new ** 0.5) if var_new > 1e-12 else 0.0
        z = (float(value) - mean_new) / std if std > 1e-9 else 0.0

        anomaly = (n_new >= self.min_samples) and (abs(z) >= self.z_threshold)

        signals[signal_name] = {"n": n_new, "mean": mean_new, "var": var_new, "last": float(value), "ts": _utc_now_iso()}
        data["baseline_id"] = baseline_id
        data["updated_at_utc"] = _utc_now_iso()

        if persist:
            self.store.save(baseline_id, data)

        return {
            "z": float(z),
            "anomaly": bool(anomaly),
            "state": signals[signal_name],
            "updated": True
        }


# =========================
# Self-Healing Engine (policy + adapters)
# =========================
@dataclass
class HealingAction:
    action: str            # kill|isolate|rollback
    mode: str              # simulate|execute
    allowed: bool
    reason: str
    target: Dict[str, Any]
    applied: bool = False
    error: Optional[str] = None
    ts_utc: str = ""

class ActionCooldown:
    def __init__(self) -> None:
        self._last: Dict[str, float] = {}

    def allow(self, signature: str, cooldown_s: int) -> bool:
        now = time.time()
        last = self._last.get(signature, 0.0)
        if now - last < cooldown_s:
            return False
        self._last[signature] = now
        return True

class SelfHealingEngine:
    def __init__(self) -> None:
        self.cooldown = ActionCooldown()

    def execute_actions(
        self,
        cfg: Dict[str, Any],
        evidence: EvidenceWriter,
        candidates: List[Dict[str, Any]]
    ) -> List[HealingAction]:
        """
        candidates: list of { "signature": str, "severity": str, "recommended": [..], "targets": {...} }
        """
        sh = cfg.get("self_heal", {}) or {}
        enabled = bool(sh.get("enabled", False))
        mode = (sh.get("mode") or "simulate").strip().lower()
        allow_destructive = bool(sh.get("allow_destructive", False))
        actions_allowed = set([a.lower() for a in (sh.get("actions") or [])])
        pid_allowlist = set(sh.get("pid_allowlist") or [])
        cooldown_s = int(sh.get("cooldown_s", 120))
        max_actions = int(sh.get("max_actions_per_scan", 3))
        rollback_command = sh.get("rollback_command")
        isolate_adapter = (sh.get("isolate_adapter") or "simulate").strip().lower()

        results: List[HealingAction] = []
        if not enabled:
            return results

        applied_count = 0

        for c in candidates:
            if applied_count >= max_actions:
                break

            signature = c.get("signature") or _sha256_text(json.dumps(c, sort_keys=True))
            if not self.cooldown.allow(signature, cooldown_s):
                continue

            recommended = [r.lower() for r in (c.get("recommended") or [])]
            target = c.get("targets") or {}
            severity = (c.get("severity") or "medium").lower()

            # Stronger posture on critical/high
            preferred = []
            if severity in {"critical"}:
                preferred = ["isolate", "kill", "rollback"]
            elif severity in {"high"}:
                preferred = ["isolate", "rollback", "kill"]
            else:
                preferred = ["rollback", "isolate"]

            plan = [a for a in preferred if a in recommended and a in actions_allowed]
            if not plan:
                continue

            for act in plan:
                if applied_count >= max_actions:
                    break

                ha = HealingAction(
                    action=act,
                    mode=mode,
                    allowed=(mode == "simulate") or (allow_destructive is True),
                    reason=c.get("reason") or "Policy-based response",
                    target=target,
                    ts_utc=_utc_now_iso(),
                )

                try:
                    if mode == "simulate":
                        ha.applied = False  # simulated
                    else:
                        # execute mode: destructive allowed gate
                        if not allow_destructive:
                            ha.allowed = False
                            ha.applied = False
                        else:
                            if act == "kill":
                                pid = target.get("pid")
                                if pid is None or int(pid) not in pid_allowlist:
                                    ha.allowed = False
                                    ha.applied = False
                                    ha.error = "PID not allowlisted"
                                else:
                                    self._kill_pid(int(pid))
                                    ha.applied = True

                            elif act == "isolate":
                                # default is simulate adapter; real isolation must be plugged in your infra
                                if isolate_adapter == "simulate":
                                    ha.applied = False
                                else:
                                    # placeholder hook: call an external adapter command
                                    self._run_isolate_adapter(isolate_adapter, target)
                                    ha.applied = True

                            elif act == "rollback":
                                if rollback_command:
                                    self._run_cmd(rollback_command)
                                    ha.applied = True
                                else:
                                    ha.applied = False
                                    ha.error = "rollback_command not configured"

                    results.append(ha)
                    applied_count += 1 if ha.applied else 0
                except Exception as e:
                    ha.error = str(e)
                    results.append(ha)

        # Evidence
        evidence.write_json("self_heal_actions.json", {"actions": [ha.__dict__ for ha in results]})
        return results

    def _kill_pid(self, pid: int) -> None:
        # Soft termination first; you can harden this further (SIGTERM -> wait -> SIGKILL).
        os.kill(pid, 15)

    def _run_cmd(self, cmd: str, timeout_s: int = 30) -> None:
        subprocess.run(cmd, shell=True, timeout=timeout_s, check=False, capture_output=True, text=True)

    def _run_isolate_adapter(self, adapter: str, target: Dict[str, Any]) -> None:
        # Adapter can be a command, container action, SDN call, etc. Kept generic.
        payload = json.dumps(target, ensure_ascii=False)
        subprocess.run([adapter, payload], timeout=30, check=False, capture_output=True, text=True)


# =========================
# ISO 21434 Cybersecurity Case Generator
# =========================
class CybersecurityCaseGenerator:
    """
    Generates audit-ready "Cybersecurity Case" artifacts based on findings + evidence.
    Output:
      - iso21434_case.json
      - iso21434_case.md
    """
    def generate(
        self,
        project: Project,
        scan_id: str,
        findings: List[Dict[str, Any]],
        actions: List[HealingAction],
        output: EvidenceWriter
    ) -> Dict[str, Any]:

        platform = getattr(project.platform_type, "value", str(project.platform_type))
        summary = self._summarize(findings)

        case = {
            "case_id": f"CSC-{scan_id}",
            "generated_at_utc": _utc_now_iso(),
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform": platform,
            },
            "scope": {
                "scanner": "RuntimeBehavioralScanner",
                "type": "Runtime & Behavioral Monitoring (replay/live)",
            },
            "claims": [
                {
                    "claim_id": "C1",
                    "statement": "Runtime and behavioral monitoring detects high-risk anomalies affecting cybersecurity goals (CIA and safety).",
                    "supported_by": summary.get("by_iso21434_ref", {}),
                },
                {
                    "claim_id": "C2",
                    "statement": "Self-healing response mitigations are executed or simulated with full evidence traceability.",
                    "supported_by": [a.__dict__ for a in actions],
                },
            ],
            "evidence": {
                "finding_count": len(findings),
                "severity_counts": summary.get("severity_counts", {}),
                "top_findings": summary.get("top_findings", []),
                "evidence_hashes": [f.get("evidence_hash") for f in findings if f.get("evidence_hash")],
            },
            "decision_records": [
                {
                    "id": "DR1",
                    "title": "Response Policy",
                    "decision": "Execute self-healing only when enabled; otherwise simulate.",
                    "rationale": "Prevent unintended operational impact; require explicit authorization for destructive actions.",
                }
            ],
            "notes": [
                "This cybersecurity case artifact is generated for audit/readiness. Integrate with your ISO/SAE 21434 work products (TARA, cybersecurity concept, verification plan).",
                "Clause references may be customized to your organization's ISO21434 mapping scheme.",
            ],
        }

        # Write artifacts
        output.write_json("iso21434_case.json", case)
        output.write_text("iso21434_case.md", self._to_markdown(case))

        return case

    def _summarize(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        sev_counts: Dict[str, int] = {}
        by_ref: Dict[str, List[Dict[str, Any]]] = {}

        # Sort by severity + confidence
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

        for f in findings:
            sev = (f.get("severity") or "medium").lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            refs = f.get("iso21434") or []
            if not refs:
                refs = ["ISO21434:VerificationValidation"]
            for r in refs:
                by_ref.setdefault(r, []).append({
                    "rule_id": f.get("rule_id"),
                    "name": f.get("rule_name"),
                    "severity": sev,
                    "confidence": f.get("confidence"),
                    "evidence_hash": f.get("evidence_hash"),
                })

        def sort_key(x: Dict[str, Any]) -> Tuple[int, float]:
            return (sev_rank.get((x.get("severity") or "medium"), 2), float(x.get("confidence") or 0.0))

        top = sorted(findings, key=sort_key, reverse=True)[:10]
        top_min = [{
            "rule_id": t.get("rule_id"),
            "rule_name": t.get("rule_name"),
            "severity": t.get("severity"),
            "confidence": t.get("confidence"),
            "evidence_hash": t.get("evidence_hash"),
        } for t in top]

        return {"severity_counts": sev_counts, "by_iso21434_ref": by_ref, "top_findings": top_min}

    def _to_markdown(self, case: Dict[str, Any]) -> str:
        lines = []
        lines.append(f"# ISO/SAE 21434 Cybersecurity Case (Auto-Generated)")
        lines.append("")
        lines.append(f"**Case ID:** {case.get('case_id')}")
        lines.append(f"**Generated (UTC):** {case.get('generated_at_utc')}")
        proj = case.get("project", {})
        lines.append(f"**Project:** {proj.get('name')} ({proj.get('platform')})")
        lines.append("")
        lines.append("## Claims")
        for c in case.get("claims", []):
            lines.append(f"- **{c.get('claim_id')}**: {c.get('statement')}")
        lines.append("")
        lines.append("## Evidence Summary")
        ev = case.get("evidence", {})
        lines.append(f"- Findings: **{ev.get('finding_count')}**")
        lines.append(f"- Severity Counts: `{json.dumps(ev.get('severity_counts', {}))}`")
        lines.append("")
        lines.append("## Top Findings")
        for t in ev.get("top_findings", []):
            lines.append(f"- {t.get('severity')} | {t.get('rule_id')} | {t.get('rule_name')} | conf={t.get('confidence')} | hash={t.get('evidence_hash')}")
        lines.append("")
        lines.append("## Decision Records")
        for dr in case.get("decision_records", []):
            lines.append(f"- **{dr.get('id')}** {dr.get('title')}: {dr.get('decision')} (Rationale: {dr.get('rationale')})")
        lines.append("")
        lines.append("## Notes")
        for n in case.get("notes", []):
            lines.append(f"- {n}")
        lines.append("")
        return "\n".join(lines)


# =========================
# Runtime & ROS2/DDS Monitoring
# =========================
class ROS2DDSMonitor:
    """
    Live monitoring is optional and best-effort.
    If ros2 CLI isn't available or permissions are limited, it falls back to replay mode using provided telemetry/logs.
    """
    def __init__(self) -> None:
        pass

    def collect_live_snapshot(self, ros_cfg: Dict[str, Any]) -> Dict[str, Any]:
        """
        Attempts:
          - `ros2 topic list`
          - `ros2 topic hz <topic>` for allowlisted topics (best-effort)
        Returns a snapshot dict to be fed into anomaly logic.
        """
        snapshot: Dict[str, Any] = {"mode": "live", "collected_at_utc": _utc_now_iso(), "topic_rates_hz": {}}
        domain_id = ros_cfg.get("ros_domain_id")
        env = os.environ.copy()
        if domain_id is not None:
            env["ROS_DOMAIN_ID"] = str(domain_id)

        topics = self._ros2_topic_list(env)
        snapshot["topics"] = topics

        allow = ros_cfg.get("topic_allowlist") or []
        deny = ros_cfg.get("topic_denylist") or []

        # Only measure allowlisted (or all if allowlist empty)
        measure = topics
        if allow:
            measure = [t for t in topics if _matches_any(t, allow)]
        if deny:
            measure = [t for t in measure if not _matches_any(t, deny)]

        # best-effort hz sampling (quick)
        for t in measure[:20]:  # cap to avoid long scans
            hz = self._ros2_topic_hz(env, t)
            if hz is not None:
                snapshot["topic_rates_hz"][t] = hz

        return snapshot

    def _ros2_topic_list(self, env: Dict[str, str]) -> List[str]:
        try:
            p = subprocess.run(["ros2", "topic", "list"], capture_output=True, text=True, timeout=6, env=env, check=False)
            if p.returncode != 0:
                return []
            return [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
        except Exception:
            return []

    def _ros2_topic_hz(self, env: Dict[str, str], topic: str) -> Optional[float]:
        """
        ros2 topic hz needs a sampling window. We do a short best-effort run and parse.
        """
        try:
            p = subprocess.run(["ros2", "topic", "hz", topic, "--window", "10"], capture_output=True, text=True, timeout=5, env=env, check=False)
            out = (p.stdout or "") + "\n" + (p.stderr or "")
            # Parse lines like: "average rate: 12.345"
            m = re.search(r"average rate:\s*([0-9.]+)", out, flags=re.IGNORECASE)
            if m:
                return float(m.group(1))
        except Exception:
            return None
        return None


# =========================
# Scanner Implementation
# =========================
class RuntimeBehavioralScanner(BaseScanner):
    """
    Production-grade runtime/behavioral scanner with:
    - baseline learning,
    - ROS2/DDS monitoring,
    - anomaly detection,
    - self-healing actions,
    - ISO 21434 cybersecurity case generation.
    """

    SCANNER_NAME = "RuntimeBehavioralScanner"
    SCANNER_VERSION = "3.0.0"

    # ISO/SAE 21434 mapping references (customizable to your org’s mapping)
    RULES: Dict[str, Dict[str, Any]] = {
        "BEHAVIORAL-001": {
            "name": "Unauthorized state transition",
            "severity": "critical",
            "iso21434": ["ISO21434:ThreatAnalysisRiskAssessment", "ISO21434:SecurityConcept"],
            "description": "System transitioned to an invalid or unsafe state.",
        },
        "BEHAVIORAL-002": {
            "name": "Behavioral drift (baseline deviation)",
            "severity": "medium",
            "iso21434": ["ISO21434:VerificationValidation"],
            "description": "Runtime metrics deviate significantly from learned baseline.",
        },
        "ROS2-001": {
            "name": "ROS2 topic rate anomaly",
            "severity": "high",
            "iso21434": ["ISO21434:SecurityMonitoring", "ISO21434:VerificationValidation"],
            "description": "ROS2 topic publish rate outside expected bounds (possible DoS/injection).",
        },
        "ROS2-002": {
            "name": "SROS2 / DDS security missing signal",
            "severity": "high",
            "iso21434": ["ISO21434:SecurityConcept", "ISO21434:ProductDevelopment"],
            "description": "DDS security / SROS2 expected but not detected in telemetry/logs/config signals.",
        },
        "RUNTIME-003": {
            "name": "Race condition observed",
            "severity": "high",
            "iso21434": ["ISO21434:ThreatAnalysisRiskAssessment", "ISO21434:VerificationValidation"],
            "description": "Concurrent access without synchronization observed in runtime events.",
        },
        "RUNTIME-004": {
            "name": "Deadlock observed",
            "severity": "critical",
            "iso21434": ["ISO21434:SecurityConcept", "ISO21434:VerificationValidation"],
            "description": "Deadlock observed in runtime events (availability/safety impact).",
        },
        "MEMORY-001": {
            "name": "Use-after-free observed",
            "severity": "critical",
            "iso21434": ["ISO21434:SecureCoding", "ISO21434:VerificationValidation"],
            "description": "Use-after-free observed (memory safety, potential RCE).",
        },
        "HEAL-001": {
            "name": "Self-healing action executed/simulated",
            "severity": "info",
            "iso21434": ["ISO21434:IncidentResponse", "ISO21434:SecurityMonitoring"],
            "description": "A policy-driven mitigation action was executed or simulated.",
        },
    }

    # Simple allowed state machine (customize or replace with learned model)
    ALLOWED_STATE_TRANSITIONS = {
        "BOOT": {"INIT"},
        "INIT": {"RUN"},
        "RUN": {"SLEEP", "SHUTDOWN", "UPDATE"},
        "SLEEP": {"RUN", "SHUTDOWN"},
        "UPDATE": {"RUN", "SHUTDOWN"},
        "SHUTDOWN": set(),
    }

    def __init__(self) -> None:
        super().__init__(ScanType.RUNTIME_BEHAVIORAL)
        self._ros2 = ROS2DDSMonitor()
        self._healer = SelfHealingEngine()
        self._case = CybersecurityCaseGenerator()

    def supports_platform(self, platform_type: PlatformType) -> bool:
        return True

    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        cfg = configuration or {}
        source_path = os.path.abspath(cfg.get("source_path", "./"))
        output_dir = cfg.get("output_dir") or os.path.join(source_path, "scan_evidence_runtime")
        scan_id = cfg.get("scan_id") or str(uuid.uuid4())

        evidence = EvidenceWriter(output_dir=output_dir)

        # Inputs
        runtime_events = cfg.get("runtime_events", []) or []
        state_transitions = cfg.get("state_transitions", []) or []
        metrics = cfg.get("metrics", {}) or {}
        logs = cfg.get("logs", []) or []

        # Optional ROS2 live snapshot
        ros_cfg = (cfg.get("ros2") or {}) if isinstance(cfg.get("ros2"), dict) else {}
        if bool(ros_cfg.get("enabled", False)) and (ros_cfg.get("mode") or "replay") == "live":
            live = self._ros2.collect_live_snapshot(ros_cfg)
            # merge into metrics.dds.topic_rates_hz
            metrics.setdefault("dds", {})
            metrics["dds"].setdefault("topic_rates_hz", {})
            metrics["dds"]["topic_rates_hz"].update(live.get("topic_rates_hz", {}))
            metrics["dds"]["topics"] = live.get("topics", [])
            metrics["dds"]["live_snapshot"] = live

        # Baseline learning
        baseline_cfg = cfg.get("baseline") or {}
        baseline_enabled = bool(baseline_cfg.get("enabled", True))
        baseline_id = baseline_cfg.get("baseline_id") or f"{getattr(project, 'name', 'project')}-default"
        persist_baseline = bool(baseline_cfg.get("persist", True))
        alpha = float(baseline_cfg.get("ewma_alpha", 0.2))
        z_th = float(baseline_cfg.get("z_threshold", 3.5))
        min_samples = int(baseline_cfg.get("min_samples", 30))

        store = BaselineStore(os.path.join(output_dir, "baselines"))
        learner = BaselineLearner(store=store, alpha=alpha, z_threshold=z_th, min_samples=min_samples)

        # Findings (internal dict form first for evidence + case gen)
        finding_dicts: List[Dict[str, Any]] = []

        # 1) Behavioral/state transitions
        finding_dicts.extend(self._analyze_state_transitions(project, state_transitions))

        # 2) Runtime event findings
        finding_dicts.extend(self._analyze_runtime_events(project, runtime_events))

        # 3) ROS2/DDS monitoring findings (bounds + security presence)
        finding_dicts.extend(self._analyze_ros2_dds(project, ros_cfg, metrics, logs))

        # 4) Baseline drift findings (metrics)
        if baseline_enabled:
            drift_findings, baseline_updates = self._analyze_baseline_drift(
                project=project,
                learner=learner,
                baseline_id=baseline_id,
                metrics=metrics,
                persist=persist_baseline,
            )
            finding_dicts.extend(drift_findings)
            evidence.write_json("baseline_updates.json", {"baseline_id": baseline_id, "updates": baseline_updates})

        # Evidence: raw findings
        evidence.write_json("runtime_findings.json", {"scan_id": scan_id, "generated_at_utc": _utc_now_iso(), "findings": finding_dicts})
        evidence.write_json("runtime_inputs_snapshot.json", {
            "scan_id": scan_id,
            "generated_at_utc": _utc_now_iso(),
            "inputs": {
                "runtime_events_count": len(runtime_events),
                "state_transitions_count": len(state_transitions),
                "metrics_keys": sorted(list(metrics.keys())),
                "logs_count": len(logs),
                "ros2_cfg": ros_cfg,
            }
        })

        # Self-healing candidates (policy-driven)
        heal_candidates = self._build_heal_candidates(finding_dicts)
        actions = self._healer.execute_actions(cfg, evidence, heal_candidates)

        # Add HEAL-001 results as ScanResults (audit trace)
        for a in actions:
            finding_dicts.append(self._heal_finding_dict(a))

        # Generate ISO 21434 cybersecurity case artifacts
        case = self._case.generate(project=project, scan_id=scan_id, findings=finding_dicts, actions=actions, output=evidence)
        evidence.write_json("run_summary.json", {
            "scan_id": scan_id,
            "scanner": self.SCANNER_NAME,
            "scanner_version": self.SCANNER_VERSION,
            "generated_at_utc": _utc_now_iso(),
            "project": {
                "id": getattr(project, "id", None),
                "name": getattr(project, "name", None),
                "platform": getattr(project.platform_type, "value", str(project.platform_type)),
            },
            "counts": self._severity_counts(finding_dicts),
            "self_heal": {"actions": [a.__dict__ for a in actions]},
            "cybersecurity_case": {"case_id": case.get("case_id")},
            "evidence_dir": output_dir,
        })

        # Convert to your ScanResult model
        return [self._to_scan_result(project, fd) for fd in finding_dicts]

    # -------------------------
    # Analysis: State transitions
    # -------------------------
    def _analyze_state_transitions(self, project: Project, transitions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for t in transitions:
            src = (t.get("from") or "").strip().upper()
            dst = (t.get("to") or "").strip().upper()
            if not src or not dst:
                continue
            allowed = self.ALLOWED_STATE_TRANSITIONS.get(src, set())
            if dst not in allowed:
                out.append(self._mk_finding(
                    rule_id="BEHAVIORAL-001",
                    project=project,
                    message=f"Illegal state transition {src} → {dst}",
                    evidence={"from": src, "to": dst, "ts": t.get("ts")},
                    confidence=0.95,
                    file_path="runtime/state",
                    line_number="N/A",
                ))
        return out

    # -------------------------
    # Analysis: Runtime events
    # -------------------------
    def _analyze_runtime_events(self, project: Project, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for ev in events:
            et = (ev.get("type") or "").lower()

            if et == "deadlock":
                out.append(self._mk_finding(
                    rule_id="RUNTIME-004",
                    project=project,
                    message="Deadlock observed in runtime event stream",
                    evidence=ev,
                    confidence=0.90,
                    file_path="runtime/events",
                    line_number="N/A",
                ))
            elif et == "race_condition":
                out.append(self._mk_finding(
                    rule_id="RUNTIME-003",
                    project=project,
                    message="Race condition observed in runtime event stream",
                    evidence=ev,
                    confidence=0.85,
                    file_path="runtime/events",
                    line_number="N/A",
                ))
            elif et in {"use_after_free", "uaf"}:
                out.append(self._mk_finding(
                    rule_id="MEMORY-001",
                    project=project,
                    message="Use-after-free observed in runtime event stream",
                    evidence=ev,
                    confidence=0.95,
                    file_path="runtime/events",
                    line_number="N/A",
                ))
        return out

    # -------------------------
    # Analysis: ROS2/DDS Monitoring
    # -------------------------
    def _analyze_ros2_dds(self, project: Project, ros_cfg: Dict[str, Any], metrics: Dict[str, Any], logs: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        if not ros_cfg:
            return out

        dds = metrics.get("dds") or {}
        topic_rates = (dds.get("topic_rates_hz") or {}) if isinstance(dds.get("topic_rates_hz"), dict) else {}

        allow = ros_cfg.get("topic_allowlist") or []
        deny = ros_cfg.get("topic_denylist") or []

        min_rates = ros_cfg.get("min_msg_rate_hz") or {}
        max_rates = ros_cfg.get("max_msg_rate_hz") or {}

        # Topic rate anomalies (DoS/injection/sensor spoofing behavior)
        for topic, hz in topic_rates.items():
            if allow and not _matches_any(topic, allow):
                continue
            if deny and _matches_any(topic, deny):
                continue

            try:
                hz_v = float(hz)
            except Exception:
                continue

            # Determine applicable bounds via glob rules
            min_bound = None
            for pat, v in (min_rates or {}).items():
                if fnmatch.fnmatch(topic, pat):
                    min_bound = float(v)
                    break

            max_bound = None
            for pat, v in (max_rates or {}).items():
                if fnmatch.fnmatch(topic, pat):
                    max_bound = float(v)
                    break

            # Simple bound checking
            if min_bound is not None and hz_v < min_bound:
                out.append(self._mk_finding(
                    rule_id="ROS2-001",
                    project=project,
                    message=f"ROS2 topic rate below minimum: {topic} {hz_v:.3f}Hz < {min_bound:.3f}Hz",
                    evidence={"topic": topic, "hz": hz_v, "min": min_bound, "max": max_bound},
                    confidence=0.75,
                    file_path="runtime/ros2",
                    line_number="N/A",
                ))
            if max_bound is not None and hz_v > max_bound:
                out.append(self._mk_finding(
                    rule_id="ROS2-001",
                    project=project,
                    message=f"ROS2 topic rate above maximum: {topic} {hz_v:.3f}Hz > {max_bound:.3f}Hz",
                    evidence={"topic": topic, "hz": hz_v, "min": min_bound, "max": max_bound},
                    confidence=0.85,
                    file_path="runtime/ros2",
                    line_number="N/A",
                ))

        # DDS/SROS2 security presence signals (best-effort heuristics)
        expect_sros2 = bool(ros_cfg.get("expect_sros2", False))
        dds_sec_required = bool(ros_cfg.get("dds_security_required", False))

        if expect_sros2 or dds_sec_required:
            log_blob = "\n".join(logs[-200:]) if logs else ""
            # heuristics: look for SROS2 / DDS security indicators
            has_sros2 = bool(re.search(r"\bsros2\b|\bROS_SECURITY_ENABLE\b|\bkeystore\b", log_blob, flags=re.IGNORECASE))
            has_dds_sec = bool(re.search(r"\bDDS Security\b|\bgovernance\.xml\b|\bpermissions\.xml\b|\bsecurity_plugins\b", log_blob, flags=re.IGNORECASE))

            missing = []
            if expect_sros2 and not has_sros2:
                missing.append("SROS2")
            if dds_sec_required and not has_dds_sec:
                missing.append("DDS_SECURITY")

            if missing:
                out.append(self._mk_finding(
                    rule_id="ROS2-002",
                    project=project,
                    message=f"Expected security signals missing: {', '.join(missing)}",
                    evidence={"missing": missing, "expect_sros2": expect_sros2, "dds_security_required": dds_sec_required},
                    confidence=0.70,
                    file_path="runtime/ros2",
                    line_number="N/A",
                ))

        return out

    # -------------------------
    # Analysis: Baseline drift
    # -------------------------
    def _analyze_baseline_drift(
        self,
        project: Project,
        learner: BaselineLearner,
        baseline_id: str,
        metrics: Dict[str, Any],
        persist: bool
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        findings: List[Dict[str, Any]] = []
        updates: List[Dict[str, Any]] = []

        # Choose signals to baseline
        # You can expand this list as you add more telemetry.
        candidates: List[Tuple[str, Optional[float]]] = []

        # Generic latency
        if "observed_latency_ms" in metrics:
            candidates.append(("latency_ms", self._to_float(metrics.get("observed_latency_ms"))))

        # CPU/mem if provided
        if "cpu_pct" in metrics:
            candidates.append(("cpu_pct", self._to_float(metrics.get("cpu_pct"))))
        if "mem_rss_mb" in metrics:
            candidates.append(("mem_rss_mb", self._to_float(metrics.get("mem_rss_mb"))))

        # DDS participants, overall topic count
        dds = metrics.get("dds") or {}
        if isinstance(dds, dict):
            if "participants" in dds:
                candidates.append(("dds_participants", self._to_float(dds.get("participants"))))
            tr = dds.get("topic_rates_hz") or {}
            if isinstance(tr, dict):
                candidates.append(("dds_topic_count", float(len(tr))))

        for sig, val in candidates:
            if val is None:
                continue
            upd = learner.update_and_score(baseline_id, sig, float(val), persist=persist)
            upd_rec = {"signal": sig, "value": val, **upd}
            updates.append(upd_rec)

            if upd.get("anomaly"):
                findings.append(self._mk_finding(
                    rule_id="BEHAVIORAL-002",
                    project=project,
                    message=f"Baseline drift detected for {sig}: z={upd.get('z'):.3f}",
                    evidence={"signal": sig, "value": val, "z": upd.get("z"), "state": upd.get("state")},
                    confidence=0.75,
                    file_path="runtime/baseline",
                    line_number="N/A",
                ))

        return findings, updates

    def _to_float(self, v: Any) -> Optional[float]:
        try:
            return float(v)
        except Exception:
            return None

    # -------------------------
    # Self-heal candidate planner
    # -------------------------
    def _build_heal_candidates(self, finding_dicts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        Convert findings into action candidates with signatures, severity, and recommended actions.
        """
        out = []
        for f in finding_dicts:
            rid = f.get("rule_id")
            sev = (f.get("severity") or "medium").lower()

            # Only act on high/critical by default (policy can widen this later)
            if sev not in {"high", "critical"}:
                continue

            evidence = f.get("evidence") or {}
            pid = evidence.get("pid")
            topic = evidence.get("topic")
            missing = evidence.get("missing")

            recommended = []
            targets = {}

            # Map finding types to recommended response actions
            if rid in {"RUNTIME-004", "MEMORY-001"}:
                # deadlock/uaf: isolate + rollback; kill if configured
                recommended = ["isolate", "rollback", "kill"]
                targets = {"pid": pid, "reason": rid}
            elif rid == "RUNTIME-003":
                recommended = ["isolate", "rollback"]
                targets = {"pid": pid, "reason": rid}
            elif rid == "ROS2-001":
                # topic rate anomaly: isolate (segment) or rollback config
                recommended = ["isolate", "rollback"]
                targets = {"topic": topic, "reason": rid}
            elif rid == "ROS2-002":
                recommended = ["rollback", "isolate"]
                targets = {"missing": missing, "reason": rid}
            elif rid == "BEHAVIORAL-001":
                recommended = ["rollback", "isolate", "kill"]
                targets = {"reason": rid}

            if not recommended:
                continue

            signature = _sha256_text(json.dumps({
                "rule_id": rid,
                "severity": sev,
                "targets": targets
            }, sort_keys=True))

            out.append({
                "signature": signature,
                "severity": sev,
                "reason": f.get("message"),
                "recommended": recommended,
                "targets": targets,
            })

        return out

    def _heal_finding_dict(self, action: HealingAction) -> Dict[str, Any]:
        return self._mk_finding(
            rule_id="HEAL-001",
            project=None,
            message=f"Self-healing action {action.action} ({action.mode}) allowed={action.allowed} applied={action.applied}",
            evidence=action.__dict__,
            confidence=0.90 if action.allowed else 0.50,
            file_path="runtime/self_heal",
            line_number="N/A",
            override_severity="info",
        )

    # -------------------------
    # Finding builder + conversion to ScanResult
    # -------------------------
    def _mk_finding(
        self,
        rule_id: str,
        project: Optional[Project],
        message: str,
        evidence: Dict[str, Any],
        confidence: float,
        file_path: str,
        line_number: str,
        override_severity: Optional[str] = None
    ) -> Dict[str, Any]:
        rule = self.RULES.get(rule_id, {})
        sev = (override_severity or rule.get("severity") or "medium").lower()
        iso = rule.get("iso21434") or ["ISO21434:VerificationValidation"]
        name = rule.get("name") or rule_id

        # Evidence hash supports audit traceability
        evidence_hash = _sha256_text(json.dumps({"rule": rule_id, "evidence": evidence}, sort_keys=True))

        return {
            "rule_id": rule_id,
            "rule_name": name,
            "severity": sev,
            "iso21434": iso,
            "message": message,
            "confidence": round(_clamp01(confidence), 3),
            "file_path": file_path,
            "line_number": line_number,
            "evidence": evidence,
            "evidence_hash": evidence_hash,
            "ts_utc": _utc_now_iso(),
        }

    def _to_scan_result(self, project: Project, fd: Dict[str, Any]) -> ScanResult:
        # Keep your model compatibility: file_path + line_number required
        return ScanResult(
            rule_id=fd.get("rule_id"),
            rule_name=fd.get("rule_name"),
            severity=fd.get("severity"),
            file_path=fd.get("file_path", "runtime"),
            line_number=str(fd.get("line_number", "N/A")),
            message=fd.get("message"),
            raw_data={
                "confidence": fd.get("confidence"),
                "evidence": fd.get("evidence"),
                "evidence_hash": fd.get("evidence_hash"),
                "iso21434": fd.get("iso21434"),
                "ts_utc": fd.get("ts_utc"),
            },
            scan_metadata={
                "scanner": self.SCANNER_NAME,
                "version": self.SCANNER_VERSION,
                "platform": getattr(project.platform_type, "value", str(project.platform_type)),
                "timestamp_utc": _utc_now_iso(),
                "iso21434_refs": fd.get("iso21434", []),
            },
        )

    def _severity_counts(self, finding_dicts: List[Dict[str, Any]]) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for f in finding_dicts:
            s = (f.get("severity") or "medium").lower()
            out[s] = out.get(s, 0) + 1
        return out
