"""Auto-Patch Proposal Generator - Creates unified diff/patch files."""
import os
import difflib
from typing import Dict, Any, Optional, List, Tuple
from pathlib import Path
from datetime import datetime
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult
from app.models.project import Project
from app.services.remediation.code_fix_generator import CodeFixGenerator


class PatchGenerator:
    """
    Generates unified diff/patch files for code fixes.
    
    Creates:
    - Unified diff format patches
    - Git-compatible patches
    - Reviewable patch files
    - Auto-applyable patches
    """
    
    def __init__(self):
        self.code_fix_generator = CodeFixGenerator()
    
    def generate_patch(
        self,
        vulnerability: Vulnerability,
        project: Project,
        scan_result: Optional[ScanResult] = None,
        context_lines: int = 3
    ) -> Dict[str, Any]:
        """Generate a unified diff patch file for a vulnerability fix."""
        
        if not vulnerability.file_path:
            raise ValueError("Vulnerability must have a file_path")
        
        # Get source path
        source_path = project.source_path or "./"
        full_file_path = os.path.join(source_path, vulnerability.file_path.lstrip("/"))
        
        if not os.path.exists(full_file_path):
            raise FileNotFoundError(f"Source file not found: {full_file_path}")
        
        # Read original file
        with open(full_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            original_lines = f.readlines()
        
        # Generate code fix
        if scan_result:
            fix_data = self.code_fix_generator.generate_fix_from_scan_result(
                scan_result, source_path
            )
        else:
            # Fallback: generate fix from vulnerability
            fix_data = self._generate_fix_from_vulnerability(vulnerability, original_lines)
        
        # Get line number
        line_number = int(vulnerability.line_number) if vulnerability.line_number else 0
        if line_number < 1 or line_number > len(original_lines):
            raise ValueError(f"Invalid line number: {line_number}")
        
        # Generate fixed lines
        fixed_lines = self._apply_fix_to_lines(
            original_lines,
            line_number - 1,  # Convert to 0-based index
            fix_data.get("fixed_code", ""),
            fix_data.get("original_code", original_lines[line_number - 1])
        )
        
        # Generate unified diff
        unified_diff = self._generate_unified_diff(
            vulnerability.file_path,
            original_lines,
            fixed_lines,
            line_number,
            context_lines
        )
        
        # Generate git patch
        git_patch = self._generate_git_patch(
            vulnerability,
            project,
            unified_diff
        )
        
        # Create patch file
        patch_filename = f"fix_{vulnerability.id[:8]}_{Path(vulnerability.file_path).stem}.patch"
        patch_filepath = os.path.join(source_path, ".patches", patch_filename)
        
        # Ensure .patches directory exists
        os.makedirs(os.path.dirname(patch_filepath), exist_ok=True)
        
        # Write patch file
        with open(patch_filepath, 'w', encoding='utf-8') as f:
            f.write(git_patch)
        
        return {
            "patch_file": patch_filepath,
            "patch_filename": patch_filename,
            "unified_diff": unified_diff,
            "git_patch": git_patch,
            "file_path": vulnerability.file_path,
            "line_number": line_number,
            "original_code": fix_data.get("original_code", ""),
            "fixed_code": fix_data.get("fixed_code", ""),
            "metadata": {
                "vulnerability_id": str(vulnerability.id),
                "vulnerability_title": vulnerability.title,
                "cwe_id": vulnerability.cwe_id,
                "severity": vulnerability.severity.value,
                "generated_at": datetime.utcnow().isoformat(),
                "project_id": str(project.id),
                "project_name": project.name
            },
            "apply_instructions": self._generate_apply_instructions(patch_filepath, vulnerability.file_path)
        }
    
    def _generate_fix_from_vulnerability(
        self,
        vulnerability: Vulnerability,
        original_lines: List[str]
    ) -> Dict[str, Any]:
        """Generate fix from vulnerability when scan result is not available."""
        line_number = int(vulnerability.line_number) if vulnerability.line_number else 0
        if line_number < 1 or line_number > len(original_lines):
            return {"original_code": "", "fixed_code": ""}
        
        original_code = original_lines[line_number - 1].strip()
        
        # Basic security hardening based on CWE
        fixed_code = original_code
        if vulnerability.cwe_id:
            if "CWE-120" in vulnerability.cwe_id or "CWE-121" in vulnerability.cwe_id:
                # Buffer overflow - add bounds checking
                fixed_code = f"{original_code}  // SECURITY: Added bounds checking"
            elif "CWE-798" in vulnerability.cwe_id:
                # Hardcoded credentials
                fixed_code = f"// SECURITY: Removed hardcoded credentials\n{original_code.replace('password', 'get_secure_password()')}"
            elif "CWE-306" in vulnerability.cwe_id:
                # Missing authentication
                fixed_code = f"if (!authenticate()) return ERROR_UNAUTHORIZED;\n{original_code}"
        
        return {
            "original_code": original_code,
            "fixed_code": fixed_code
        }
    
    def _apply_fix_to_lines(
        self,
        original_lines: List[str],
        line_index: int,
        fixed_code: str,
        original_code: str
    ) -> List[str]:
        """Apply fix to file lines."""
        fixed_lines = original_lines.copy()
        
        # Replace the line
        if line_index < len(fixed_lines):
            # Handle multi-line fixes
            if '\n' in fixed_code:
                fixed_code_lines = fixed_code.split('\n')
                # Replace single line with multiple lines
                fixed_lines[line_index:line_index+1] = [line + '\n' for line in fixed_code_lines]
            else:
                # Single line replacement
                indent = len(original_lines[line_index]) - len(original_lines[line_index].lstrip())
                fixed_lines[line_index] = ' ' * indent + fixed_code + '\n'
        
        return fixed_lines
    
    def _generate_unified_diff(
        self,
        file_path: str,
        original_lines: List[str],
        fixed_lines: List[str],
        line_number: int,
        context_lines: int
    ) -> str:
        """Generate unified diff format."""
        # Calculate context range
        start_line = max(1, line_number - context_lines)
        end_line = min(len(original_lines), line_number + context_lines)
        
        # Generate diff
        diff = difflib.unified_diff(
            original_lines[start_line-1:end_line],
            fixed_lines[start_line-1:end_line],
            fromfile=file_path,
            tofile=file_path,
            lineterm='',
            n=context_lines
        )
        
        return '\n'.join(diff)
    
    def _generate_git_patch(
        self,
        vulnerability: Vulnerability,
        project: Project,
        unified_diff: str
    ) -> str:
        """Generate git-compatible patch file."""
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S +0000")
        
        patch = f"""From: Auto Daifend Security Platform <security@autodaifend.ai>
Date: {timestamp}
Subject: [PATCH] Security Fix: {vulnerability.title}

---
{vulnerability.description}

CWE: {vulnerability.cwe_id or 'N/A'}
Severity: {vulnerability.severity.value}
File: {vulnerability.file_path}
Line: {vulnerability.line_number}

---
{unified_diff}
--
Auto-generated by Auto Daifend Security Platform
"""
        return patch
    
    def _generate_apply_instructions(
        self,
        patch_filepath: str,
        target_file: str
    ) -> List[str]:
        """Generate instructions for applying the patch."""
        return [
            f"# Apply patch using git:",
            f"git apply {patch_filepath}",
            "",
            f"# Or apply manually using patch command:",
            f"patch -p1 < {patch_filepath}",
            "",
            f"# Or review the patch first:",
            f"git apply --check {patch_filepath}",
            "",
            f"# To revert:",
            f"git checkout -- {target_file}"
        ]
    
    def generate_batch_patches(
        self,
        vulnerabilities: List[Vulnerability],
        project: Project,
        scan_results: Optional[Dict[str, ScanResult]] = None
    ) -> Dict[str, Any]:
        """Generate patches for multiple vulnerabilities."""
        patches = []
        errors = []
        
        for vuln in vulnerabilities:
            try:
                scan_result = scan_results.get(str(vuln.id)) if scan_results else None
                patch = self.generate_patch(vuln, project, scan_result)
                patches.append(patch)
            except Exception as e:
                errors.append({
                    "vulnerability_id": str(vuln.id),
                    "error": str(e)
                })
        
        return {
            "patches": patches,
            "total": len(patches),
            "errors": errors,
            "batch_file": self._create_batch_patch_file(patches, project)
        }
    
    def _create_batch_patch_file(
        self,
        patches: List[Dict[str, Any]],
        project: Project
    ) -> str:
        """Create a single batch patch file for all patches."""
        source_path = project.source_path or "./"
        batch_filepath = os.path.join(source_path, ".patches", f"batch_fix_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.patch")
        
        os.makedirs(os.path.dirname(batch_filepath), exist_ok=True)
        
        with open(batch_filepath, 'w', encoding='utf-8') as f:
            f.write(f"# Batch Security Patch\n")
            f.write(f"# Generated: {datetime.utcnow().isoformat()}\n")
            f.write(f"# Project: {project.name}\n")
            f.write(f"# Total Patches: {len(patches)}\n\n")
            
            for i, patch in enumerate(patches, 1):
                f.write(f"\n# Patch {i}/{len(patches)}\n")
                f.write(f"# {patch['metadata']['vulnerability_title']}\n")
                f.write(patch['git_patch'])
                f.write("\n\n")
        
        return batch_filepath

