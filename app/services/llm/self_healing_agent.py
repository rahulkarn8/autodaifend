"""LLM-powered self-healing agent for automated vulnerability remediation."""
from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
import os
from app.models.vulnerability import Vulnerability
from app.models.scan import ScanResult
from app.models.remediation import Remediation, RemediationType, RemediationStatus
from app.services.llm.provider import get_llm_provider, LLMProvider


class LLMSelfHealingAgent:
    """LLM-powered agent that analyzes vulnerabilities and generates intelligent fixes."""
    
    def __init__(self, db: Session, provider: Optional[LLMProvider] = None):
        self.db = db
        self.llm = provider or get_llm_provider()
        if self.llm is None:
            raise ValueError("LLM provider is not available. Install required packages (openai, anthropic, or transformers) or set use_llm=False.")
        self.system_prompt = self._get_system_prompt()
    
    def analyze_vulnerability(
        self,
        vulnerability: Vulnerability,
        scan_result: Optional[ScanResult] = None,
        context_code: Optional[str] = None
    ) -> Dict[str, Any]:
        """Analyze a vulnerability using LLM to understand root cause and impact."""
        
        # Build context
        context = self._build_vulnerability_context(vulnerability, scan_result, context_code)
        
        prompt = f"""Analyze this automotive cybersecurity vulnerability:

Vulnerability Details:
- Title: {vulnerability.title}
- Description: {vulnerability.description}
- Severity: {vulnerability.severity.value}
- CWE ID: {vulnerability.cwe_id or 'N/A'}
- CVE ID: {vulnerability.cve_id or 'N/A'}
- File: {vulnerability.file_path or 'N/A'}
- Line: {vulnerability.line_number or 'N/A'}
- Component: {vulnerability.component or 'N/A'}

{context}

Provide a detailed analysis including:
1. Root cause analysis
2. Attack scenario in automotive context
3. Potential impact on vehicle safety and security
4. Compliance implications (ISO 21434, UNECE R155)
5. Recommended remediation approach
"""
        
        analysis = self.llm.generate(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.2,
            max_tokens=1500
        )
        
        # Parse structured analysis
        structured_analysis = self._parse_analysis(analysis)
        
        return {
            "vulnerability_id": str(vulnerability.id),
            "analysis": analysis,
            "structured_analysis": structured_analysis,
            "root_cause": structured_analysis.get("root_cause", ""),
            "attack_scenario": structured_analysis.get("attack_scenario", ""),
            "impact": structured_analysis.get("impact", ""),
            "compliance_implications": structured_analysis.get("compliance_implications", []),
            "remediation_approach": structured_analysis.get("remediation_approach", "")
        }
    
    def generate_code_fix(
        self,
        vulnerability: Vulnerability,
        scan_result: Optional[ScanResult] = None,
        original_code: Optional[str] = None,
        context_code: Optional[str] = None,
        include_explanation: bool = True
    ) -> Dict[str, Any]:
        """Generate a secure code fix using LLM."""
        
        # Get original code if not provided
        if not original_code and scan_result:
            original_code = scan_result.raw_data.get("line", "") if scan_result.raw_data else ""
        
        # Build context
        context = self._build_vulnerability_context(vulnerability, scan_result, context_code)
        
        # Get remediation guidance
        remediation_guidance = ""
        if scan_result and scan_result.scan_metadata:
            remediation_guidance = scan_result.scan_metadata.get("remediation_suggestion", "")
        
        prompt = f"""Generate a secure code fix for this automotive cybersecurity vulnerability:

Vulnerability:
- Title: {vulnerability.title}
- Description: {vulnerability.description}
- CWE ID: {vulnerability.cwe_id or 'N/A'}
- Severity: {vulnerability.severity.value}

Original Code:
```c
{original_code or 'Not available'}
```

Context Code (surrounding lines):
```c
{context_code or 'Not available'}
```

Remediation Guidance:
{remediation_guidance or 'Follow secure coding practices for automotive systems'}

Requirements:
1. Fix must be secure and follow AUTOSAR/automotive security best practices
2. Maintain functionality while eliminating the vulnerability
3. Use safe alternatives (e.g., strncpy_s instead of strcpy)
4. Add input validation where needed
5. Ensure memory safety
6. Consider ISO 21434 and UNECE R155 compliance

Generate the fixed code with explanation.
"""
        
        response = self.llm.generate(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.1,  # Lower temperature for code generation
            max_tokens=2000
        )
        
        # Parse code fix from response
        fix_data = self._parse_code_fix(response, original_code)
        
        result = {
            "vulnerability_id": str(vulnerability.id),
            "original_code": original_code,
            "fixed_code": fix_data.get("fixed_code", ""),
            "explanation": fix_data.get("explanation", "") if include_explanation else "",
            "reasoning": fix_data.get("reasoning", ""),
            "security_improvements": fix_data.get("security_improvements", []),
            "compliance_notes": fix_data.get("compliance_notes", []),
            "confidence_score": fix_data.get("confidence_score", 0.8)
        }
        
        return result
    
    def generate_remediation_plan(
        self,
        vulnerability: Vulnerability,
        scan_result: Optional[ScanResult] = None
    ) -> Dict[str, Any]:
        """Generate a comprehensive remediation plan."""
        
        # Analyze vulnerability first
        analysis = self.analyze_vulnerability(vulnerability, scan_result)
        
        # Generate code fix
        fix = self.generate_code_fix(vulnerability, scan_result)
        
        # Generate testing strategy
        testing_strategy = self._generate_testing_strategy(vulnerability, fix)
        
        return {
            "vulnerability_id": str(vulnerability.id),
            "analysis": analysis,
            "code_fix": fix,
            "testing_strategy": testing_strategy,
            "remediation_steps": [
                {
                    "step": 1,
                    "action": "Review vulnerability analysis",
                    "description": analysis.get("root_cause", "")
                },
                {
                    "step": 2,
                    "action": "Apply code fix",
                    "description": fix.get("explanation", ""),
                    "code": fix.get("fixed_code", "")
                },
                {
                    "step": 3,
                    "action": "Run regression tests",
                    "description": testing_strategy.get("regression_tests", "")
                },
                {
                    "step": 4,
                    "action": "Verify fix with security scan",
                    "description": "Re-run security scan to confirm vulnerability is resolved"
                },
                {
                    "step": 5,
                    "action": "Update documentation",
                    "description": "Document the fix and lessons learned"
                }
            ],
            "estimated_time": self._estimate_remediation_time(vulnerability),
            "priority": "high" if vulnerability.severity.value in ["critical", "high"] else "medium"
        }
    
    def explain_remediation(
        self,
        remediation: Remediation,
        vulnerability: Optional[Vulnerability] = None
    ) -> Dict[str, Any]:
        """Generate human-readable explanation of a remediation."""
        
        if not vulnerability:
            vulnerability = self.db.query(Vulnerability).filter(
                Vulnerability.id == remediation.vulnerability_id
            ).first()
        
        if not vulnerability:
            return {"error": "Vulnerability not found"}
        
        prompt = f"""Explain this code remediation in plain English for automotive security engineers:

Original Code:
```c
{remediation.original_code or 'N/A'}
```

Fixed Code:
```c
{remediation.generated_code or 'N/A'}
```

Vulnerability:
- {vulnerability.title}
- {vulnerability.description}
- CWE: {vulnerability.cwe_id or 'N/A'}

Provide:
1. What the vulnerability was
2. Why the fix works
3. How it improves security
4. Automotive-specific considerations
5. Compliance benefits (ISO 21434, UNECE R155)
"""
        
        explanation = self.llm.generate(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.3,
            max_tokens=1000
        )
        
        return {
            "remediation_id": str(remediation.id),
            "explanation": explanation,
            "vulnerability_title": vulnerability.title,
            "original_code": remediation.original_code,
            "fixed_code": remediation.generated_code,
            "status": remediation.status.value
        }
    
    def _build_vulnerability_context(
        self,
        vulnerability: Vulnerability,
        scan_result: Optional[ScanResult],
        context_code: Optional[str]
    ) -> str:
        """Build context string for LLM prompt."""
        context_parts = []
        
        if scan_result:
            if scan_result.raw_data:
                context_parts.append(f"Scan Rule: {scan_result.rule_id}")
                if scan_result.raw_data.get("iso21434_clause"):
                    context_parts.append(f"ISO 21434 Clause: {scan_result.raw_data.get('iso21434_clause')}")
        
        if vulnerability.attack_scenario:
            context_parts.append(f"Attack Scenario: {vulnerability.attack_scenario}")
        
        if vulnerability.impact:
            context_parts.append(f"Impact: {vulnerability.impact}")
        
        if context_code:
            context_parts.append(f"Code Context: {context_code[:500]}...")  # Limit length
        
        return "\n".join(context_parts) if context_parts else "No additional context available."
    
    def _parse_analysis(self, analysis_text: str) -> Dict[str, Any]:
        """Parse LLM analysis into structured format."""
        # Try to extract structured information
        structured = {
            "root_cause": "",
            "attack_scenario": "",
            "impact": "",
            "compliance_implications": [],
            "remediation_approach": ""
        }
        
        # Simple parsing - in production, use structured output
        lines = analysis_text.split("\n")
        current_section = None
        
        for line in lines:
            line_lower = line.lower()
            if "root cause" in line_lower:
                current_section = "root_cause"
            elif "attack scenario" in line_lower:
                current_section = "attack_scenario"
            elif "impact" in line_lower:
                current_section = "impact"
            elif "compliance" in line_lower or "iso 21434" in line_lower or "unece" in line_lower:
                current_section = "compliance_implications"
            elif "remediation" in line_lower or "fix" in line_lower:
                current_section = "remediation_approach"
            elif current_section and line.strip():
                if current_section == "compliance_implications":
                    structured[current_section].append(line.strip())
                else:
                    structured[current_section] += line.strip() + " "
        
        return structured
    
    def _parse_code_fix(self, response: str, original_code: str) -> Dict[str, Any]:
        """Parse code fix from LLM response."""
        fix_data = {
            "fixed_code": "",
            "explanation": "",
            "reasoning": "",
            "security_improvements": [],
            "compliance_notes": [],
            "confidence_score": 0.8
        }
        
        # Extract code blocks
        if "```c" in response:
            code_blocks = response.split("```c")
            for block in code_blocks[1:]:
                code = block.split("```")[0].strip()
                if code and not fix_data["fixed_code"]:
                    fix_data["fixed_code"] = code
        elif "```" in response:
            code_blocks = response.split("```")
            for i, block in enumerate(code_blocks):
                if i % 2 == 1:  # Odd indices are code blocks
                    code = block.strip()
                    if code and not fix_data["fixed_code"]:
                        fix_data["fixed_code"] = code
        
        # Extract explanation (text before/after code)
        if "```" in response:
            parts = response.split("```")
            for part in parts:
                if "```" not in part and part.strip():
                    if not fix_data["explanation"]:
                        fix_data["explanation"] = part.strip()
                    else:
                        fix_data["reasoning"] += part.strip() + " "
        else:
            fix_data["explanation"] = response
        
        # Look for security improvements
        if "security" in response.lower() or "improvement" in response.lower():
            lines = response.split("\n")
            for line in lines:
                if any(keyword in line.lower() for keyword in ["security", "safe", "validate", "prevent"]):
                    fix_data["security_improvements"].append(line.strip())
        
        # Look for compliance notes
        if "iso 21434" in response.lower() or "unece" in response.lower() or "compliance" in response.lower():
            lines = response.split("\n")
            for line in lines:
                if any(keyword in line.lower() for keyword in ["iso", "unece", "compliance", "21434"]):
                    fix_data["compliance_notes"].append(line.strip())
        
        return fix_data
    
    def _generate_testing_strategy(
        self,
        vulnerability: Vulnerability,
        fix: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Generate testing strategy for the fix."""
        prompt = f"""Generate a testing strategy for this vulnerability fix:

Vulnerability: {vulnerability.title}
CWE: {vulnerability.cwe_id or 'N/A'}
Original Code: {fix.get('original_code', 'N/A')}
Fixed Code: {fix.get('fixed_code', 'N/A')}

Provide:
1. Unit test cases
2. Integration test scenarios
3. Security test cases
4. Regression test checklist
"""
        
        strategy = self.llm.generate(
            prompt=prompt,
            system_prompt=self.system_prompt,
            temperature=0.2,
            max_tokens=1000
        )
        
        return {
            "strategy": strategy,
            "regression_tests": self._extract_regression_tests(strategy),
            "security_tests": self._extract_security_tests(strategy)
        }
    
    def _extract_regression_tests(self, strategy_text: str) -> List[str]:
        """Extract regression test cases from strategy."""
        tests = []
        lines = strategy_text.split("\n")
        for line in lines:
            if "test" in line.lower() or "verify" in line.lower():
                tests.append(line.strip())
        return tests[:5]  # Limit to 5
    
    def _extract_security_tests(self, strategy_text: str) -> List[str]:
        """Extract security test cases from strategy."""
        tests = []
        lines = strategy_text.split("\n")
        for line in lines:
            if "security" in line.lower() or "attack" in line.lower() or "exploit" in line.lower():
                tests.append(line.strip())
        return tests[:5]  # Limit to 5
    
    def _estimate_remediation_time(self, vulnerability: Vulnerability) -> str:
        """Estimate time needed for remediation."""
        severity = vulnerability.severity.value
        if severity == "critical":
            return "2-4 hours"
        elif severity == "high":
            return "1-2 hours"
        elif severity == "medium":
            return "30-60 minutes"
        else:
            return "15-30 minutes"
    
    def _get_system_prompt(self) -> str:
        """Get system prompt for LLM."""
        return """You are an expert automotive cybersecurity engineer specializing in:
- AUTOSAR Classic and Adaptive platforms
- ROS2 security
- ISO/SAE 21434 compliance
- UNECE R155/R156 regulations
- Secure coding practices for embedded systems
- Memory safety and secure communication

Your task is to analyze vulnerabilities and generate secure code fixes that:
1. Eliminate security vulnerabilities
2. Maintain functionality
3. Follow automotive security best practices
4. Ensure compliance with ISO 21434 and UNECE R155
5. Use safe alternatives (e.g., bounded functions, input validation)

Always provide clear explanations and reasoning for your fixes."""

