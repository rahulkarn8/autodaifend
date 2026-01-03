"""Reporting engine for generating PDF reports, heatmaps, and scorecards."""
import os
from typing import Dict, Any, List, Optional
from datetime import datetime
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.pdfgen import canvas
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd
import numpy as np
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from sqlalchemy.orm import Session
from app.models.project import Project
from app.models.vulnerability import Vulnerability, VulnerabilitySeverity
from app.models.threat import Threat
from app.models.compliance import ComplianceCheck, ComplianceStandard
from app.models.scan import Scan
from app.core.config import settings
from app.services.explainable_ai.engine import ExplainableAIEngine


class ReportingEngine:
    """Engine for generating executive and audit-ready reports."""
    
    def __init__(self, db: Session):
        self.db = db
        self.ai_engine = ExplainableAIEngine()
        self.output_path = Path(settings.REPORT_OUTPUT_PATH)
        self.output_path.mkdir(parents=True, exist_ok=True)
    
    @staticmethod
    def _get_enum_value(obj):
        """Safely extract value from enum or return string representation."""
        if hasattr(obj, 'value'):
            return obj.value
        return str(obj)
    
    def _generate_remediation_guidance(self, check: ComplianceCheck, standard: ComplianceStandard, findings: List[Dict[str, Any]] = None) -> List[str]:
        """Generate actionable remediation guidance based on compliance gaps and findings."""
        guidance = []
        gaps = check.gaps or []
        if findings is None:
            findings = check.findings or []
        clause_mapping = check.clause_mapping or {}
        clause_id = clause_mapping.get("clause_id", "")
        
        # Generate guidance based on gap types
        for gap in gaps:
            gap_type = gap.get("type", "")
            gap_details = gap.get("details", "")
            gap_count = gap.get("count", 0)
            
            if gap_type == "open_vulnerabilities":
                # Get specific vulnerability details from findings
                vuln_findings = [f for f in findings if f.get("type") == "vulnerability"]
                if vuln_findings:
                    critical_high = [f for f in vuln_findings if f.get("severity", "").lower() in ["critical", "high"]]
                    guidance.append(
                        f"Address {gap_count} open vulnerability/vulnerabilities. "
                        f"{len(critical_high)} are CRITICAL or HIGH severity and require immediate attention."
                    )
                    guidance.append(
                        "For each vulnerability: (1) Navigate to the Vulnerabilities page, (2) Click 'Generate Remediation' "
                        "for each finding, (3) Review the generated fix, (4) Apply the remediation, "
                        "(5) Run a regression scan to verify the fix."
                    )
                    if critical_high:
                        guidance.append(
                            f"Priority: Start with {len(critical_high)} critical/high severity vulnerabilities. "
                            "These pose the highest risk and should be remediated first."
                        )
                else:
                    guidance.append(
                        f"Address {gap_count} open vulnerability/vulnerabilities. Review each finding, "
                        "prioritize by severity, and implement appropriate fixes."
                    )
            elif gap_type == "unaddressed_findings":
                scan_findings = [f for f in findings if f.get("type") == "scan_result"]
                guidance.append(
                    f"Review and address {len(scan_findings) if scan_findings else gap_count} scan finding(s). "
                    "Each finding must be resolved through one of these actions:"
                )
                guidance.append(
                    "(1) Generate and apply a code fix using the platform's remediation engine, "
                    "(2) Mark as false positive with documented justification, "
                    "or (3) Accept as residual risk with risk assessment documentation."
                )
                if scan_findings:
                    # Group by severity
                    by_severity = {}
                    for f in scan_findings:
                        sev = f.get("severity", "unknown").lower()
                        by_severity.setdefault(sev, []).append(f)
                    if by_severity:
                        sev_summary = ", ".join([f"{len(v)} {k}" for k, v in by_severity.items()])
                        guidance.append(f"Findings breakdown: {sev_summary}. Prioritize critical and high severity items.")
            elif gap_type == "remediation_not_verified":
                guidance.append(
                    f"Verify {gap_count} remediation(s). Run regression scans to confirm that the applied fixes "
                    "successfully resolve the vulnerabilities without introducing new issues."
                )
                guidance.append(
                    "Use the platform's verification workflow: Apply remediation → Run regression scan → "
                    "Review results → Mark as verified if successful."
                )
            elif gap_type == "stale_scan_evidence":
                guidance.append(
                    f"Run fresh security scans. The last scan is outdated ({gap_details if isinstance(gap_details, str) else 'see details'}). "
                    "Schedule and execute comprehensive security scans to ensure current evidence of compliance."
                )
            elif gap_type == "no_completed_scan":
                guidance.append(
                    "Execute security scans. No completed scans found for this clause. "
                    "Run appropriate security scans (static code analysis, dynamic analysis, etc.) to generate evidence."
                )
            elif gap_type == "no_evidence":
                guidance.append(
                    "Generate compliance evidence. No vulnerabilities or scan results mapped to this clause. "
                    "Ensure that security testing and analysis activities are performed and results are properly mapped."
                )
        
        # Add standard-specific guidance
        if standard == ComplianceStandard.ISO_SAE_21434:
            if clause_id.startswith("6.4"):
                guidance.append(
                    "Ensure security requirements are properly documented and implemented. "
                    "Review threat analysis and risk assessment (TARA) results and ensure security controls are in place."
                )
            elif clause_id.startswith("7"):
                guidance.append(
                    "Conduct comprehensive security testing. Perform static analysis, dynamic analysis, "
                    "and penetration testing as required by ISO/SAE 21434 Section 7."
                )
        elif standard == ComplianceStandard.UNECE_R155:
            guidance.append(
                "Ensure cybersecurity management system (CSMS) requirements are met. "
                "Document threat analysis, implement security controls, and maintain evidence of continuous monitoring."
            )
        
        # Add general guidance if no specific guidance was generated
        if not guidance:
            guidance.append(
                "Review the compliance check details and associated findings. "
                "Address all identified vulnerabilities and ensure proper evidence is collected and documented."
            )
            guidance.append(
                "Use the platform's remediation tools to generate and apply fixes, "
                "then verify compliance through regression scanning."
            )
        
        return guidance
    
    def generate_comprehensive_report(
        self,
        project: Project,
        include_heatmap: bool = True,
        include_scorecard: bool = True
    ) -> str:
        """Generate a comprehensive PDF report for a project."""
        filename = f"report_{project.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = self.output_path / filename
        
        # Get all data
        vulnerabilities = project.vulnerabilities
        threats = project.threats
        compliance_checks = project.compliance_checks
        scans = project.scans
        
        # Create PDF
        doc = SimpleDocTemplate(str(filepath), pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30
        )
        story.append(Paragraph("Automotive Cybersecurity Report", title_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Project Information
        story.append(Paragraph("Project Information", styles['Heading2']))
        project_type = self._get_enum_value(project.project_type)
        platform_type = self._get_enum_value(project.platform_type)
        project_data = [
            ["Project Name:", project.name],
            ["Type:", project_type],
            ["Platform:", platform_type],
            ["Version:", project.version or "N/A"],
            ["Manufacturer:", project.manufacturer or "N/A"],
            ["Report Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
        ]
        project_table = Table(project_data, colWidths=[2*inch, 4*inch])
        project_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(project_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", styles['Heading2']))
        exec_summary = self._generate_executive_summary(project, vulnerabilities, threats, compliance_checks)
        story.append(Paragraph(exec_summary, styles['Normal']))
        story.append(Spacer(1, 0.3*inch))
        
        # Risk Heatmap
        if include_heatmap:
            story.append(PageBreak())
            story.append(Paragraph("Risk Heatmap", styles['Heading2']))
            heatmap_data = self.ai_engine.explain_risk_heatmap(vulnerabilities, threats, compliance_checks)
            story.append(Paragraph(heatmap_data["plain_english_summary"], styles['Normal']))
            story.append(Spacer(1, 0.2*inch))
            
            # Risk by component table
            if heatmap_data.get("component_risks"):
                component_data = [["Component", "Critical", "High", "Medium", "Low", "Total"]]
                for component, risks in heatmap_data["component_risks"].items():
                    component_data.append([
                        component,
                        str(risks["critical"]),
                        str(risks["high"]),
                        str(risks["medium"]),
                        str(risks["low"]),
                        str(risks["total"])
                    ])
                
                component_table = Table(component_data, colWidths=[2*inch, 0.8*inch, 0.8*inch, 0.8*inch, 0.8*inch, 0.8*inch])
                component_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(component_table)
                story.append(Spacer(1, 0.3*inch))
        
        # Vulnerabilities
        story.append(PageBreak())
        story.append(Paragraph("Vulnerabilities", styles['Heading2']))
        story.append(Paragraph(f"Total: {len(vulnerabilities)} vulnerabilities found", styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        for vuln in vulnerabilities[:20]:  # Limit to first 20 for report size
            vuln_explanation = self.ai_engine.explain_vulnerability(vuln)
            severity = self._get_enum_value(vuln.severity)
            story.append(Paragraph(f"<b>{vuln.title}</b> ({severity.upper()})", styles['Heading3']))
            story.append(Paragraph(vuln_explanation["plain_english_explanation"], styles['Normal']))
            if vuln_explanation.get("attack_scenario"):
                story.append(Paragraph(f"<b>Attack Scenario:</b> {vuln_explanation['attack_scenario']}", styles['Normal']))
            story.append(Spacer(1, 0.1*inch))
        
        if len(vulnerabilities) > 20:
            story.append(Paragraph(f"... and {len(vulnerabilities) - 20} more vulnerabilities (see full report)", styles['Normal']))
        
        # Compliance Scorecard
        if include_scorecard:
            story.append(PageBreak())
            story.append(Paragraph("Compliance Scorecard", styles['Heading2']))
            
            # Group by standard
            by_standard = {}
            for check in compliance_checks:
                standard = check.clause_mapping.get("standard", "unknown") if check.clause_mapping else "unknown"
                if standard not in by_standard:
                    by_standard[standard] = []
                by_standard[standard].append(check)
            
            for standard, checks in by_standard.items():
                story.append(Paragraph(f"{standard}", styles['Heading3']))
                
                compliant = len([c for c in checks if self._get_enum_value(c.status) == "compliant"])
                non_compliant = len([c for c in checks if self._get_enum_value(c.status) == "non_compliant"])
                partial = len([c for c in checks if self._get_enum_value(c.status) == "partial"])
                total = len(checks)
                
                scorecard_data = [
                    ["Status", "Count", "Percentage"],
                    ["Compliant", str(compliant), f"{(compliant/total*100):.1f}%" if total > 0 else "0%"],
                    ["Non-Compliant", str(non_compliant), f"{(non_compliant/total*100):.1f}%" if total > 0 else "0%"],
                    ["Partial", str(partial), f"{(partial/total*100):.1f}%" if total > 0 else "0%"],
                    ["Total", str(total), "100%"]
                ]
                
                scorecard_table = Table(scorecard_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
                scorecard_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))
                story.append(scorecard_table)
                story.append(Spacer(1, 0.2*inch))
        
        # Build PDF
        doc.build(story)
        
        return str(filepath)
    
    def generate_risk_heatmap_image(
        self,
        project: Project,
        output_format: str = "png"
    ) -> str:
        """Generate a risk heatmap visualization."""
        vulnerabilities = project.vulnerabilities
        
        # Prepare data
        component_risks = {}
        for vuln in vulnerabilities:
            component = vuln.component or "Unknown"
            if component not in component_risks:
                component_risks[component] = {
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0
                }
            severity = self._get_enum_value(vuln.severity)
            component_risks[component][severity] += 1
        
        # Create DataFrame
        df_data = []
        for component, risks in component_risks.items():
            for severity, count in risks.items():
                df_data.append({
                    "Component": component,
                    "Severity": severity.capitalize(),
                    "Count": count
                })
        
        if not df_data:
            # Create empty heatmap
            df = pd.DataFrame({"Component": ["No Data"], "Severity": ["None"], "Count": [0]})
        else:
            df = pd.DataFrame(df_data)
            df_pivot = df.pivot_table(index="Component", columns="Severity", values="Count", fill_value=0)
            df = df_pivot
        
        # Create heatmap
        plt.figure(figsize=(12, 8))
        sns.heatmap(
            df,
            annot=True,
            fmt=".0f",
            cmap="YlOrRd",
            cbar_kws={"label": "Vulnerability Count"},
            linewidths=0.5
        )
        plt.title(f"Risk Heatmap - {project.name}", fontsize=16, fontweight="bold")
        plt.xlabel("Severity", fontsize=12)
        plt.ylabel("Component", fontsize=12)
        plt.tight_layout()
        
        # Save
        filename = f"heatmap_{project.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{output_format}"
        filepath = self.output_path / filename
        plt.savefig(str(filepath), dpi=300, bbox_inches='tight')
        plt.close()
        
        return str(filepath)
    
    def generate_compliance_scorecard(
        self,
        project: Project,
        standards: Optional[List[ComplianceStandard]] = None
    ) -> Dict[str, Any]:
        """Generate a compliance scorecard."""
        if standards is None:
            standards = list(ComplianceStandard)
        
        scorecard = {
            "project_id": str(project.id),
            "project_name": project.name,
            "generated_at": datetime.now().isoformat(),
            "standards": {}
        }
        
        compliance_checks = project.compliance_checks
        
        for standard in standards:
            standard_checks = [
                c for c in compliance_checks
                if c.clause_mapping and c.clause_mapping.get("standard") == standard.value
            ]
            
            if not standard_checks:
                continue
            
            total = len(standard_checks)
            compliant = len([c for c in standard_checks if self._get_enum_value(c.status) == "compliant"])
            non_compliant = len([c for c in standard_checks if self._get_enum_value(c.status) == "non_compliant"])
            partial = len([c for c in standard_checks if self._get_enum_value(c.status) == "partial"])
            
            avg_score = sum(c.compliance_score for c in standard_checks) / total if total > 0 else 0.0
            
            scorecard["standards"][standard.value] = {
                "total_requirements": total,
                "compliant": compliant,
                "non_compliant": non_compliant,
                "partial": partial,
                "compliance_percentage": (compliant / total * 100) if total > 0 else 0.0,
                "average_score": avg_score,
                "status": "compliant" if non_compliant == 0 and partial == 0 else "non_compliant" if compliant == 0 else "partial"
            }
        
        return scorecard
    
    def _generate_executive_summary(
        self,
        project: Project,
        vulnerabilities: List[Vulnerability],
        threats: List[Threat],
        compliance_checks: List[ComplianceCheck]
    ) -> str:
        """Generate executive summary text."""
        total_vulns = len(vulnerabilities)
        critical_vulns = len([v for v in vulnerabilities if v.severity == VulnerabilitySeverity.CRITICAL])
        high_vulns = len([v for v in vulnerabilities if v.severity == VulnerabilitySeverity.HIGH])
        
        summary = f"This report presents a comprehensive cybersecurity analysis for {project.name}. "
        summary += f"A total of {total_vulns} vulnerabilities were identified, including {critical_vulns} critical and {high_vulns} high severity issues. "
        
        if critical_vulns > 0:
            summary += "Immediate remediation is required for critical vulnerabilities. "
        
        summary += f"{len(threats)} threat scenarios were identified through TARA analysis. "
        
        # Compliance summary
        non_compliant = len([c for c in compliance_checks if self._get_enum_value(c.status) == "non_compliant"])
        if non_compliant > 0:
            summary += f"{non_compliant} compliance requirements are non-compliant and require attention. "
        
        summary += "Detailed findings, remediation recommendations, and compliance mappings are provided in the following sections."
        
        return summary
    
    def generate_compliance_report_pdf(
        self,
        project: Project,
        standard: ComplianceStandard
    ) -> str:
        """Generate a PDF compliance report for a specific standard."""
        # Get project name - handle None, empty string, or missing
        project_name = (project.name or "").strip()
        if not project_name:
            project_name = f"Project {str(project.id)[:8]}"
        
        filename = f"compliance_{standard.value}_{project_name.replace(' ', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = self.output_path / filename
        
        # Get compliance checks for this standard
        compliance_checks = [
            c for c in project.compliance_checks
            if c.clause_mapping and c.clause_mapping.get("standard") == standard.value
        ]
        
        # Create PDF
        doc = SimpleDocTemplate(str(filepath), pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title - Make project name prominent
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=10
        )
        story.append(Paragraph(f"Compliance Report - {standard.value}", title_style))
        subtitle_style = ParagraphStyle(
            'Subtitle',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#000000'),
            spaceAfter=20
        )
        story.append(Paragraph(f"<b>Project:</b> {project_name}", subtitle_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Project Information
        story.append(Paragraph("Project Information", styles['Heading2']))
        project_data = [
            ["Project Name:", project_name],
            ["Standard:", standard.value],
            ["Report Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
        ]
        project_table = Table(project_data, colWidths=[2*inch, 4*inch])
        project_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(project_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Compliance Summary
        story.append(Paragraph("Compliance Summary", styles['Heading2']))
        total = len(compliance_checks)
        compliant = len([c for c in compliance_checks if self._get_enum_value(c.status) == "compliant"])
        non_compliant = len([c for c in compliance_checks if self._get_enum_value(c.status) == "non_compliant"])
        partial = len([c for c in compliance_checks if self._get_enum_value(c.status) == "partial"])
        avg_score = sum(c.compliance_score for c in compliance_checks) / total if total > 0 else 0.0
        
        summary_data = [
            ["Metric", "Value"],
            ["Total Requirements", str(total)],
            ["Compliant", str(compliant)],
            ["Non-Compliant", str(non_compliant)],
            ["Partial", str(partial)],
            ["Compliance Percentage", f"{(compliant/total*100):.1f}%" if total > 0 else "0%"],
            ["Average Score", f"{avg_score:.2f}"]
        ]
        
        summary_table = Table(summary_data, colWidths=[3*inch, 3*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Non-Compliant Items with Remediation Guidance
        non_compliant_checks = [c for c in compliance_checks if self._get_enum_value(c.status) in {"non_compliant", "partial"}]
        if non_compliant_checks:
            story.append(PageBreak())
            story.append(Paragraph("Non-Compliant Items & Remediation Guidance", styles['Heading2']))
            story.append(Spacer(1, 0.1*inch))
            
            for idx, check in enumerate(non_compliant_checks, 1):
                clause_id = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
                clause_title = check.clause_mapping.get("clause_title", "N/A") if check.clause_mapping else "N/A"
                status = self._get_enum_value(check.status)
                score = check.compliance_score
                
                # Non-compliant item header
                item_style = ParagraphStyle(
                    'NonCompliantItem',
                    parent=styles['Heading3'],
                    fontSize=12,
                    textColor=colors.HexColor('#d32f2f'),
                    spaceAfter=8
                )
                story.append(Paragraph(f"{idx}. {clause_id}: {clause_title}", item_style))
                
                # Status and score
                status_para = Paragraph(
                    f"<b>Status:</b> {status.upper()} | <b>Compliance Score:</b> {score:.2f}/1.0",
                    styles['Normal']
                )
                story.append(status_para)
                story.append(Spacer(1, 0.1*inch))
                
                # Gaps (what's wrong) - Enhanced with detailed information
                gaps = check.gaps or []
                if gaps:
                    story.append(Paragraph("<b>Identified Compliance Gaps (Detailed):</b>", styles['Normal']))
                    for gap in gaps:
                        gap_type = gap.get("type", "unknown")
                        gap_details = gap.get("details", "")
                        gap_count = gap.get("count", 0)
                        
                        gap_text = f"<b>• {gap_type.replace('_', ' ').title()}</b>"
                        if gap_count:
                            gap_text += f" - <b>{gap_count} item(s) affected</b>"
                        
                        # Detailed gap information
                        if gap_details:
                            if isinstance(gap_details, list):
                                gap_text += f"<br/>  Details: {len(gap_details)} specific items"
                                # Show first few items if it's a list of dicts
                                if gap_details and isinstance(gap_details[0], dict):
                                    for item in gap_details[:3]:
                                        item_id = item.get("id", "N/A")
                                        item_title = item.get("title", item.get("name", "N/A"))
                                        gap_text += f"<br/>    - {item_title} (ID: {item_id})"
                                if len(gap_details) > 3:
                                    gap_text += f"<br/>    ... and {len(gap_details) - 3} more items"
                            elif isinstance(gap_details, dict):
                                gap_text += f"<br/>  Details: {gap_details.get('title', gap_details.get('description', 'See details'))}"
                            else:
                                gap_text += f"<br/>  Details: {str(gap_details)[:300]}"
                        
                        story.append(Paragraph(gap_text, styles['Normal']))
                        story.append(Spacer(1, 0.05*inch))
                    story.append(Spacer(1, 0.1*inch))
                
                # Findings (what was found) - Enhanced with detailed information
                findings = check.findings or []
                if findings:
                    story.append(Paragraph("<b>Related Findings (Detailed):</b>", styles['Normal']))
                    for finding in findings[:10]:  # Show up to 10 findings with full details
                        finding_type = finding.get("type", "unknown")
                        finding_title = finding.get("title", finding.get("rule_name", "N/A"))
                        finding_severity = finding.get("severity", "N/A")
                        finding_id = finding.get("id", finding.get("rule_id", finding.get("rule_id", "N/A")))
                        file_path = finding.get("file_path", "N/A")
                        line_number = finding.get("line_number", "N/A")
                        cwe_id = finding.get("cwe_id", "N/A")
                        rule_id = finding.get("rule_id", finding_id)
                        
                        # Build detailed finding text
                        finding_text = f"<b>Finding {findings.index(finding) + 1}: {finding_title}</b><br/>"
                        finding_text += f"Type: {finding_type.title()} | Severity: <b>{finding_severity.upper()}</b> | CWE: {cwe_id}<br/>"
                        finding_text += f"Location: {file_path}"
                        if line_number and line_number != "N/A":
                            finding_text += f" (Line {line_number})"
                        finding_text += f"<br/>Rule ID: {rule_id}"
                        
                        # Add match reasons if available
                        match_reasons = finding.get("match_reasons", [])
                        if match_reasons:
                            if isinstance(match_reasons, list):
                                finding_text += f"<br/>Match Reasons: {', '.join(str(r) for r in match_reasons[:3])}"
                            else:
                                finding_text += f"<br/>Match Reasons: {str(match_reasons)[:100]}"
                        
                        story.append(Paragraph(finding_text, styles['Normal']))
                        story.append(Spacer(1, 0.05*inch))
                    if len(findings) > 10:
                        story.append(Paragraph(f"<i>... and {len(findings) - 10} more findings (see detailed compliance checks section)</i>", styles['Normal']))
                    story.append(Spacer(1, 0.1*inch))
                
                # Remediation Guidance - Enhanced with specific steps
                remediation_guidance = self._generate_remediation_guidance(check, standard, findings)
                if remediation_guidance:
                    story.append(Paragraph("<b>How to Achieve Compliance (Step-by-Step Remediation):</b>", styles['Normal']))
                    for idx, guidance_item in enumerate(remediation_guidance, 1):
                        # Format as numbered steps
                        step_text = f"<b>Step {idx}:</b> {guidance_item}"
                        story.append(Paragraph(step_text, styles['Normal']))
                        story.append(Spacer(1, 0.05*inch))
                    story.append(Spacer(1, 0.1*inch))
                
                story.append(Spacer(1, 0.2*inch))
        
        # Detailed Compliance Checks
        story.append(PageBreak())
        story.append(Paragraph("Detailed Compliance Checks (All Items)", styles['Heading2']))
        if compliance_checks:
            check_data = [["Clause", "Status", "Score", "Evidence"]]
            for check in compliance_checks[:50]:  # Limit to first 50
                clause = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
                status = self._get_enum_value(check.status)
                score = f"{check.compliance_score:.2f}"
                
                # Handle evidence - it might be a list/dict (JSON) or string
                evidence = check.evidence
                if evidence:
                    if isinstance(evidence, (list, dict)):
                        # Convert JSON to string representation
                        evidence_str = f"{len(evidence)} evidence items" if isinstance(evidence, list) else "Evidence available"
                    else:
                        evidence_str = str(evidence)
                    if len(evidence_str) > 50:
                        evidence_str = evidence_str[:47] + "..."
                else:
                    evidence_str = "N/A"
                
                check_data.append([clause, status, score, evidence_str])
            
            check_table = Table(check_data, colWidths=[1.5*inch, 1*inch, 0.8*inch, 2.7*inch])
            check_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(check_table)
        else:
            story.append(Paragraph("No compliance checks found for this standard.", styles['Normal']))
            story.append(Spacer(1, 0.2*inch))
            story.append(Paragraph(
                "To generate compliance checks, run a compliance check for this project and standard. "
                "Compliance checks are automatically generated when scans complete, or can be manually triggered via the compliance API.",
                styles['Normal']
            ))
        
        # Build PDF
        doc.build(story)
        
        return str(filepath)
    
    def generate_compliance_report_excel(
        self,
        project: Project,
        standard: ComplianceStandard
    ) -> str:
        """Generate an Excel compliance report for a specific standard."""
        # Get project name - handle None, empty string, or missing
        project_name = (project.name or "").strip()
        if not project_name:
            project_name = f"Project {str(project.id)[:8]}"
        
        filename = f"compliance_{standard.value}_{project_name.replace(' ', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        filepath = self.output_path / filename
        
        # Get compliance checks for this standard
        compliance_checks = [
            c for c in project.compliance_checks
            if c.clause_mapping and c.clause_mapping.get("standard") == standard.value
        ]
        
        # Create workbook
        wb = Workbook()
        ws = wb.active
        ws.title = "Compliance Report"
        
        # Header styles
        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF", size=12)
        title_font = Font(bold=True, size=14)
        
        # Title - Make project name prominent
        ws['A1'] = f"Compliance Report - {standard.value}"
        ws['A1'].font = title_font
        ws.merge_cells('A1:D1')
        ws['A2'] = f"Project: {project_name}"
        ws['A2'].font = Font(bold=True, size=12)
        ws['A3'] = f"Report Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        
        # Summary
        row = 5
        ws[f'A{row}'] = "Compliance Summary"
        ws[f'A{row}'].font = title_font
        
        row += 1
        headers = ["Metric", "Value"]
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=row, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center', vertical='center')
        
        total = len(compliance_checks)
        compliant = len([c for c in compliance_checks if self._get_enum_value(c.status) == "compliant"])
        non_compliant = len([c for c in compliance_checks if self._get_enum_value(c.status) == "non_compliant"])
        partial = len([c for c in compliance_checks if self._get_enum_value(c.status) == "partial"])
        avg_score = sum(c.compliance_score for c in compliance_checks) / total if total > 0 else 0.0
        
        summary_data = [
            ["Total Requirements", total],
            ["Compliant", compliant],
            ["Non-Compliant", non_compliant],
            ["Partial", partial],
            ["Compliance Percentage", f"{(compliant/total*100):.1f}%" if total > 0 else "0%"],
            ["Average Score", f"{avg_score:.2f}"]
        ]
        
        for data_row in summary_data:
            row += 1
            for col, value in enumerate(data_row, 1):
                ws.cell(row=row, column=col).value = value
        
        # Non-Compliant Items with Remediation
        non_compliant_checks = [c for c in compliance_checks if self._get_enum_value(c.status) in {"non_compliant", "partial"}]
        if non_compliant_checks:
            row += 2
            ws[f'A{row}'] = "Non-Compliant Items & Remediation Guidance"
            ws[f'A{row}'].font = title_font
            
            for check in non_compliant_checks:
                row += 1
                clause_id = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
                clause_title = check.clause_mapping.get("clause_title", "N/A") if check.clause_mapping else "N/A"
                status = self._get_enum_value(check.status)
                
                ws.cell(row=row, column=1).value = f"{clause_id}: {clause_title}"
                ws.cell(row=row, column=1).font = Font(bold=True, color="D32F2F")
                ws.cell(row=row, column=2).value = f"Status: {status.upper()}"
                ws.cell(row=row, column=3).value = f"Score: {check.compliance_score:.2f}"
                
                # Gaps - Detailed
                gaps = check.gaps or []
                if gaps:
                    row += 1
                    ws.cell(row=row, column=1).value = "Compliance Gaps:"
                    ws.cell(row=row, column=1).font = Font(bold=True)
                    for gap in gaps:
                        row += 1
                        gap_type = gap.get("type", "unknown")
                        gap_details = gap.get("details", "")
                        gap_count = gap.get("count", 0)
                        gap_text = f"{gap_type.replace('_', ' ').title()}"
                        if gap_count:
                            gap_text += f" ({gap_count} items)"
                        if gap_details:
                            if isinstance(gap_details, list):
                                gap_text += f": {len(gap_details)} specific items"
                            else:
                                gap_text += f": {str(gap_details)[:150]}"
                        ws.cell(row=row, column=2).value = gap_text
                        ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True)
                
                # Findings - Detailed
                findings = check.findings or []
                if findings:
                    row += 1
                    ws.cell(row=row, column=1).value = "Related Findings:"
                    ws.cell(row=row, column=1).font = Font(bold=True)
                    for finding in findings[:10]:
                        row += 1
                        finding_title = finding.get("title", finding.get("rule_name", "N/A"))
                        finding_severity = finding.get("severity", "N/A")
                        file_path = finding.get("file_path", "N/A")
                        line_number = finding.get("line_number", "N/A")
                        cwe_id = finding.get("cwe_id", "N/A")
                        finding_text = f"{finding_title} | Severity: {finding_severity} | CWE: {cwe_id} | Location: {file_path}"
                        if line_number and line_number != "N/A":
                            finding_text += f" (Line {line_number})"
                        ws.cell(row=row, column=2).value = finding_text
                        ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True)
                    if len(findings) > 10:
                        row += 1
                        ws.cell(row=row, column=2).value = f"... and {len(findings) - 10} more findings"
                
                # Remediation Guidance - Step-by-step
                remediation_guidance = self._generate_remediation_guidance(check, standard, findings)
                if remediation_guidance:
                    row += 1
                    ws.cell(row=row, column=1).value = "Step-by-Step Remediation:"
                    ws.cell(row=row, column=1).font = Font(bold=True)
                    for idx, guidance_item in enumerate(remediation_guidance, 1):
                        row += 1
                        ws.cell(row=row, column=2).value = f"Step {idx}: {guidance_item}"
                        ws.cell(row=row, column=2).alignment = Alignment(wrap_text=True)
                
                row += 1  # Spacing between items
        
        # Detailed checks
        row += 2
        ws[f'A{row}'] = "Detailed Compliance Checks (All Items)"
        ws[f'A{row}'].font = title_font
        
        row += 1
        headers = ["Clause", "Status", "Score", "Evidence"]
        for col, header in enumerate(headers, 1):
            cell = ws.cell(row=row, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center', vertical='center')
        
        for check in compliance_checks:
            row += 1
            clause = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
            ws.cell(row=row, column=1).value = clause
            ws.cell(row=row, column=2).value = self._get_enum_value(check.status)
            ws.cell(row=row, column=3).value = check.compliance_score
            
            # Handle evidence - it might be a list/dict (JSON) or string
            evidence = check.evidence
            if evidence:
                if isinstance(evidence, (list, dict)):
                    evidence_str = f"{len(evidence)} evidence items" if isinstance(evidence, list) else "Evidence available"
                else:
                    evidence_str = str(evidence)
            else:
                evidence_str = "N/A"
            ws.cell(row=row, column=4).value = evidence_str
        
        # Adjust column widths
        ws.column_dimensions['A'].width = 20
        ws.column_dimensions['B'].width = 15
        ws.column_dimensions['C'].width = 10
        ws.column_dimensions['D'].width = 50
        
        # Save
        wb.save(str(filepath))
        
        return str(filepath)
    
    def generate_all_compliance_report_pdf(
        self,
        project: Project
    ) -> str:
        """Generate a PDF compliance report covering all standards."""
        # Get project name - handle None, empty string, or missing
        project_name = (project.name or "").strip()
        if not project_name:
            project_name = f"Project {str(project.id)[:8]}"
        
        filename = f"compliance_all_standards_{project_name.replace(' ', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filepath = self.output_path / filename
        
        # Get all compliance checks
        compliance_checks = project.compliance_checks
        
        # Group by standard
        by_standard = {}
        for check in compliance_checks:
            standard = check.clause_mapping.get("standard", "unknown") if check.clause_mapping else "unknown"
            if standard not in by_standard:
                by_standard[standard] = []
            by_standard[standard].append(check)
        
        # Create PDF
        doc = SimpleDocTemplate(str(filepath), pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=10
        )
        story.append(Paragraph("Compliance Report - All Standards", title_style))
        subtitle_style = ParagraphStyle(
            'Subtitle',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#000000'),
            spaceAfter=20
        )
        story.append(Paragraph(f"<b>Project:</b> {project_name}", subtitle_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Project Information
        story.append(Paragraph("Project Information", styles['Heading2']))
        project_data = [
            ["Project Name:", project_name],
            ["Report Date:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")]
        ]
        project_table = Table(project_data, colWidths=[2*inch, 4*inch])
        project_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(project_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Summary by Standard
        story.append(Paragraph("Summary by Standard", styles['Heading2']))
        summary_data = [["Standard", "Total", "Compliant", "Non-Compliant", "Partial", "Compliance %", "Avg Score"]]
        
        for standard, checks in by_standard.items():
            total = len(checks)
            compliant = len([c for c in checks if self._get_enum_value(c.status) == "compliant"])
            non_compliant = len([c for c in checks if self._get_enum_value(c.status) == "non_compliant"])
            partial = len([c for c in checks if self._get_enum_value(c.status) == "partial"])
            avg_score = sum(c.compliance_score for c in checks) / total if total > 0 else 0.0
            compliance_pct = (compliant / total * 100) if total > 0 else 0.0
            
            summary_data.append([
                standard,
                str(total),
                str(compliant),
                str(non_compliant),
                str(partial),
                f"{compliance_pct:.1f}%",
                f"{avg_score:.2f}"
            ])
        
        summary_table = Table(summary_data, colWidths=[1.5*inch, 0.7*inch, 0.7*inch, 0.9*inch, 0.7*inch, 1*inch, 0.8*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 9),
            ('FONTSIZE', (0, 1), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Detailed checks by standard
        for standard, checks in by_standard.items():
            story.append(PageBreak())
            story.append(Paragraph(f"{standard} - Detailed Checks", styles['Heading2']))
            
            check_data = [["Clause", "Status", "Score", "Evidence"]]
            for check in checks[:30]:  # Limit per standard
                clause = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
                status = self._get_enum_value(check.status)
                score = f"{check.compliance_score:.2f}"
                
                # Handle evidence - it might be a list/dict (JSON) or string
                evidence = check.evidence
                if evidence:
                    if isinstance(evidence, (list, dict)):
                        # Convert JSON to string representation
                        evidence_str = f"{len(evidence)} evidence items" if isinstance(evidence, list) else "Evidence available"
                    else:
                        evidence_str = str(evidence)
                    if len(evidence_str) > 50:
                        evidence_str = evidence_str[:47] + "..."
                else:
                    evidence_str = "N/A"
                
                check_data.append([clause, status, score, evidence_str])
            
            check_table = Table(check_data, colWidths=[1.5*inch, 1*inch, 0.8*inch, 2.7*inch])
            check_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 9),
                ('FONTSIZE', (0, 1), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))
            story.append(check_table)
        
        # Build PDF
        doc.build(story)
        
        return str(filepath)
    
    def generate_all_compliance_report_excel(
        self,
        project: Project
    ) -> str:
        """Generate an Excel compliance report covering all standards."""
        # Get project name - handle None, empty string, or missing
        project_name = (project.name or "").strip()
        if not project_name:
            project_name = f"Project {str(project.id)[:8]}"
        
        filename = f"compliance_all_standards_{project_name.replace(' ', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        filepath = self.output_path / filename
        
        # Get all compliance checks
        compliance_checks = project.compliance_checks
        
        # Group by standard
        by_standard = {}
        for check in compliance_checks:
            standard = check.clause_mapping.get("standard", "unknown") if check.clause_mapping else "unknown"
            if standard not in by_standard:
                by_standard[standard] = []
            by_standard[standard].append(check)
        
        # Create workbook
        wb = Workbook()
        
        # Summary sheet
        ws_summary = wb.active
        ws_summary.title = "Summary"
        
        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(bold=True, color="FFFFFF", size=12)
        title_font = Font(bold=True, size=14)
        
        ws_summary['A1'] = "Compliance Report - All Standards"
        ws_summary['A1'].font = title_font
        ws_summary.merge_cells('A1:G1')
        ws_summary['A2'] = f"Project: {project_name}"
        ws_summary['A2'].font = Font(bold=True, size=12)
        ws_summary['A3'] = f"Report Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        
        row = 5
        headers = ["Standard", "Total", "Compliant", "Non-Compliant", "Partial", "Compliance %", "Avg Score"]
        for col, header in enumerate(headers, 1):
            cell = ws_summary.cell(row=row, column=col)
            cell.value = header
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal='center', vertical='center')
        
        for standard, checks in by_standard.items():
            row += 1
            total = len(checks)
            compliant = len([c for c in checks if self._get_enum_value(c.status) == "compliant"])
            non_compliant = len([c for c in checks if self._get_enum_value(c.status) == "non_compliant"])
            partial = len([c for c in checks if self._get_enum_value(c.status) == "partial"])
            avg_score = sum(c.compliance_score for c in checks) / total if total > 0 else 0.0
            compliance_pct = (compliant / total * 100) if total > 0 else 0.0
            
            ws_summary.cell(row=row, column=1).value = standard
            ws_summary.cell(row=row, column=2).value = total
            ws_summary.cell(row=row, column=3).value = compliant
            ws_summary.cell(row=row, column=4).value = non_compliant
            ws_summary.cell(row=row, column=5).value = partial
            ws_summary.cell(row=row, column=6).value = f"{compliance_pct:.1f}%"
            ws_summary.cell(row=row, column=7).value = f"{avg_score:.2f}"
        
        # Adjust column widths
        for col in range(1, 8):
            ws_summary.column_dimensions[get_column_letter(col)].width = 15
        
        # Create sheet for each standard
        for standard, checks in by_standard.items():
            ws = wb.create_sheet(title=standard[:31])  # Excel sheet name limit
            
            ws['A1'] = f"{standard} - Detailed Checks"
            ws['A1'].font = title_font
            ws.merge_cells('A1:D1')
            
            row = 3
            headers = ["Clause", "Status", "Score", "Evidence"]
            for col, header in enumerate(headers, 1):
                cell = ws.cell(row=row, column=col)
                cell.value = header
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = Alignment(horizontal='center', vertical='center')
            
            for check in checks:
                row += 1
                clause = check.clause_mapping.get("clause_id", "N/A") if check.clause_mapping else "N/A"
                ws.cell(row=row, column=1).value = clause
                ws.cell(row=row, column=2).value = self._get_enum_value(check.status)
                ws.cell(row=row, column=3).value = check.compliance_score
                
                # Handle evidence - it might be a list/dict (JSON) or string
                evidence = check.evidence
                if evidence:
                    if isinstance(evidence, (list, dict)):
                        evidence_str = f"{len(evidence)} evidence items" if isinstance(evidence, list) else "Evidence available"
                    else:
                        evidence_str = str(evidence)
                else:
                    evidence_str = "N/A"
                ws.cell(row=row, column=4).value = evidence_str
            
            # Adjust column widths
            ws.column_dimensions['A'].width = 20
            ws.column_dimensions['B'].width = 15
            ws.column_dimensions['C'].width = 10
            ws.column_dimensions['D'].width = 50
        
        # Save
        wb.save(str(filepath))
        
        return str(filepath)

