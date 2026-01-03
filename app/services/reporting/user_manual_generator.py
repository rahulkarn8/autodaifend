"""
User Manual Generator for Auto Daifend Platform
Generates a comprehensive PDF user manual with Daifend AI Corp branding.
"""
import os
from datetime import datetime
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, 
    PageBreak, Image, KeepTogether, ListFlowable, ListItem
)
from reportlab.pdfgen import canvas
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from app.core.config import settings


class UserManualGenerator:
    """Generates comprehensive user manual PDF with Daifend AI Corp branding."""
    
    def __init__(self):
        self.output_path = Path(settings.REPORT_OUTPUT_PATH)
        self.output_path.mkdir(parents=True, exist_ok=True)
        self.company_name = "Daifend AI Corp"
        self.product_name = "Auto Daifend"
        self.current_year = datetime.now().year
    
    def generate_manual(self) -> str:
        """Generate the complete user manual PDF."""
        filename = f"Auto_Daifend_User_Manual_{datetime.now().strftime('%Y%m%d')}.pdf"
        filepath = self.output_path / filename
        
        doc = SimpleDocTemplate(
            str(filepath),
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=28,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=20,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        
        heading1_style = ParagraphStyle(
            'CustomHeading1',
            parent=styles['Heading1'],
            fontSize=20,
            textColor=colors.HexColor('#3B82F6'),
            spaceAfter=12,
            spaceBefore=20,
            fontName='Helvetica-Bold'
        )
        
        heading2_style = ParagraphStyle(
            'CustomHeading2',
            parent=styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#8B5CF6'),
            spaceAfter=10,
            spaceBefore=16,
            fontName='Helvetica-Bold'
        )
        
        heading3_style = ParagraphStyle(
            'CustomHeading3',
            parent=styles['Heading3'],
            fontSize=14,
            textColor=colors.HexColor('#06B6D4'),
            spaceAfter=8,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        )
        
        normal_style = ParagraphStyle(
            'CustomNormal',
            parent=styles['Normal'],
            fontSize=11,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=8,
            alignment=TA_JUSTIFY,
            leading=14
        )
        
        # Cover Page
        story.append(Spacer(1, 2*inch))
        story.append(Paragraph(f"{self.product_name}", title_style))
        story.append(Spacer(1, 0.3*inch))
        story.append(Paragraph(
            "Automotive Cybersecurity Platform",
            ParagraphStyle(
                'Subtitle',
                parent=styles['Normal'],
                fontSize=18,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER,
                spaceAfter=20
            )
        ))
        story.append(Spacer(1, 0.5*inch))
        story.append(Paragraph(
            "User Manual",
            ParagraphStyle(
                'ManualTitle',
                parent=styles['Normal'],
                fontSize=24,
                textColor=colors.HexColor('#1a1a1a'),
                alignment=TA_CENTER,
                spaceAfter=30
            )
        ))
        story.append(Spacer(1, 1*inch))
        story.append(Paragraph(
            f"Version 1.0",
            ParagraphStyle(
                'Version',
                parent=styles['Normal'],
                fontSize=12,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER,
                spaceAfter=10
            )
        ))
        story.append(Paragraph(
            f"{datetime.now().strftime('%B %Y')}",
            ParagraphStyle(
                'Date',
                parent=styles['Normal'],
                fontSize=12,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER,
                spaceAfter=30
            )
        ))
        story.append(Spacer(1, 1.5*inch))
        story.append(Paragraph(
            f"© {self.current_year} {self.company_name}. All rights reserved.",
            ParagraphStyle(
                'Copyright',
                parent=styles['Normal'],
                fontSize=10,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER,
                spaceAfter=5
            )
        ))
        story.append(Paragraph(
            f"{self.product_name}™ and Daifend™ are trademarks of {self.company_name}.",
            ParagraphStyle(
                'Trademark',
                parent=styles['Normal'],
                fontSize=9,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER
            )
        ))
        
        story.append(PageBreak())
        
        # Table of Contents
        story.append(Paragraph("Table of Contents", heading1_style))
        story.append(Spacer(1, 0.2*inch))
        
        toc_items = [
            ("1. Introduction", 3),
            ("1.1 Overview", 3),
            ("1.2 Key Features", 3),
            ("1.3 System Requirements", 4),
            ("2. Getting Started", 4),
            ("2.1 Login and Authentication", 4),
            ("2.2 Dashboard Overview", 5),
            ("2.3 Navigation", 5),
            ("3. Project Management", 6),
            ("3.1 Creating a Project", 6),
            ("3.2 Project Configuration", 6),
            ("3.3 Viewing Project Details", 7),
            ("4. Security Scanning", 7),
            ("4.1 Static Code Analysis", 7),
            ("4.2 Firmware Analysis", 8),
            ("4.3 Runtime & Behavioral Analysis", 8),
            ("4.4 Automated TARA & Threat Modeling", 9),
            ("4.5 Cloud & Backend Security", 9),
            ("4.6 AI / Autonomous Security", 9),
            ("5. Vulnerability Management", 10),
            ("5.1 Viewing Vulnerabilities", 10),
            ("5.2 Vulnerability Details", 10),
            ("5.3 Generating Remediations", 11),
            ("5.4 Applying Fixes", 11),
            ("6. Threat Modeling", 12),
            ("6.1 TARA Analysis", 12),
            ("6.2 Threat Details", 12),
            ("6.3 Attack Trees", 13),
            ("7. Compliance Management", 13),
            ("7.1 Compliance Standards", 13),
            ("7.2 Compliance Checks", 14),
            ("7.3 Compliance Reports", 14),
            ("8. Remediation & Self-Healing", 15),
            ("8.1 Remediation Generation", 15),
            ("8.2 Auto-Patch Proposals", 15),
            ("8.3 Fix Verification", 16),
            ("8.4 OTA Rollback Orchestration", 16),
            ("9. Cybersecurity Cases", 16),
            ("9.1 Creating Cases", 16),
            ("9.2 Linking Work Products", 17),
            ("9.3 Case Export", 17),
            ("10. Security Plans", 17),
            ("10.1 Plan Generation", 17),
            ("10.2 Work Product Tracking", 18),
            ("11. Quantum-Ready Crypto Suite", 18),
            ("11.1 Crypto Inventory Scanner", 18),
            ("11.2 PQC Policy Engine", 19),
            ("11.3 Self-Healing Rules", 19),
            ("12. Reports", 19),
            ("12.1 Comprehensive Reports", 19),
            ("12.2 Compliance Reports", 20),
            ("12.3 Risk Heatmaps", 20),
            ("13. User Management", 20),
            ("13.1 User Roles", 20),
            ("13.2 Creating Users", 21),
            ("14. Document Management", 21),
            ("14.1 Uploading Documents", 21),
            ("14.2 Document Organization", 21),
            ("15. Global Threat Intelligence", 22),
            ("15.1 Viewing Global Threats", 22),
            ("15.2 Threat Analytics", 22),
            ("16. Best Practices", 22),
            ("17. Troubleshooting", 23),
            ("18. Support & Contact", 23),
        ]
        
        toc_data = []
        for item, page in toc_items:
            toc_data.append([item, str(page)])
        
        toc_table = Table(toc_data, colWidths=[5*inch, 1*inch])
        toc_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#1a1a1a')),
            ('ALIGN', (0, 0), (0, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'RIGHT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(toc_table)
        
        story.append(PageBreak())
        
        # 1. Introduction
        story.append(Paragraph("1. Introduction", heading1_style))
        
        story.append(Paragraph("1.1 Overview", heading2_style))
        story.append(Paragraph(
            f"{self.product_name} is a production-grade Automotive Cybersecurity Platform designed to "
            "help automotive manufacturers, suppliers, and security teams identify, assess, and remediate "
            "security vulnerabilities in vehicle software, firmware, and connected systems. The platform "
            "provides comprehensive security analysis, compliance management, threat modeling, and "
            "automated remediation capabilities aligned with automotive cybersecurity standards including "
            "ISO/SAE 21434, UNECE R155/R156, AUTOSAR Security, and NIST frameworks.",
            normal_style
        ))
        
        story.append(Paragraph("1.2 Key Features", heading2_style))
        key_features = [
            "Deep Static and Dynamic Code Analysis for AUTOSAR Classic/Adaptive, ROS2, ECU firmware, OTA, and V2X systems",
            "Automated compliance checking with ISO/SAE 21434, UNECE R155/R156, AUTOSAR Security, and NIST",
            "AI-powered threat modeling and TARA (Threat Analysis and Risk Assessment) automation",
            "Automated attack tree generation and cybersecurity case building",
            "Self-healing security engine with automated code fix generation and verification",
            "Quantum-ready cryptographic analysis and post-quantum cryptography (PQC) policy enforcement",
            "Comprehensive reporting with executive dashboards and audit-ready evidence",
            "Global threat intelligence integration with real-time CVE feeds",
            "Document management system for compliance artifacts",
            "Role-based access control with predefined automotive security roles"
        ]
        
        for feature in key_features:
            story.append(Paragraph(f"• {feature}", normal_style))
        
        story.append(Paragraph("1.3 System Requirements", heading2_style))
        story.append(Paragraph(
            "The platform is accessible via web browser. Supported browsers include Chrome, Firefox, "
            "Safari, and Edge (latest versions). The backend requires Python 3.11+ and supports both "
            "PostgreSQL and SQLite databases. For production deployments, PostgreSQL is recommended.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 2. Getting Started
        story.append(Paragraph("2. Getting Started", heading1_style))
        
        story.append(Paragraph("2.1 Login and Authentication", heading2_style))
        story.append(Paragraph(
            "To access the platform, navigate to the login page and enter your credentials. Default "
            "administrator credentials are 'admin' / 'password' (change these in production). The platform "
            "uses JWT-based authentication with role-based access control (RBAC).",
            normal_style
        ))
        story.append(Paragraph(
            "After successful login, you will be redirected to the Dashboard, which provides an overview "
            "of your security posture, including project counts, vulnerability statistics, and threat levels.",
            normal_style
        ))
        
        story.append(Paragraph("2.2 Dashboard Overview", heading2_style))
        story.append(Paragraph(
            "The Dashboard is your central command center, displaying:",
            normal_style
        ))
        dashboard_items = [
            "Total Projects: Number of projects in the system",
            "Critical/High Vulnerabilities: Count of high-severity security issues",
            "Critical Threats: Number of critical-level threats identified",
            "Risk Heatmap: Visual representation of vulnerabilities across projects",
            "Recent Projects: Quick access to your most recent projects",
            "Latest Global Threats: Real-time automotive security threats from NVD",
            "Global Threat Analytics: Graphs showing threat severity distribution, CVSS scores, trends, and categories"
        ]
        for item in dashboard_items:
            story.append(Paragraph(f"• {item}", normal_style))
        
        story.append(Paragraph("2.3 Navigation", heading2_style))
        story.append(Paragraph(
            "Use the left sidebar to navigate between different sections:",
            normal_style
        ))
        nav_items = [
            "Dashboard: Overview and analytics",
            "Projects: Manage and view projects",
            "Scans: View and manage security scans",
            "Vulnerabilities: Browse and manage security vulnerabilities",
            "Compliance: View compliance status and generate reports",
            "Threats: Manage threat models and TARA analysis",
            "Remediations: View and apply security fixes",
            "Cases: Build cybersecurity cases",
            "Plans: Generate and manage security plans",
            "Quantum Crypto: Quantum-ready cryptographic analysis",
            "Reports: Generate comprehensive reports",
            "Audit Logs: View system audit trail",
            "User Management: Manage users and roles (Admin only)",
            "Documents: Manage compliance documents"
        ]
        for item in nav_items:
            story.append(Paragraph(f"• {item}", normal_style))
        
        story.append(PageBreak())
        
        # 3. Project Management
        story.append(Paragraph("3. Project Management", heading1_style))
        
        story.append(Paragraph("3.1 Creating a Project", heading2_style))
        story.append(Paragraph(
            "To create a new project:",
            normal_style
        ))
        create_steps = [
            "Navigate to the Projects page",
            "Click the 'Create New Project' button",
            "Fill in the project details:",
            "  - Project Name (required, must be unique)",
            "  - Project Type (Vehicle, ECU, Software Component, etc.)",
            "  - Platform Type (AUTOSAR Classic, AUTOSAR Adaptive, ROS2, ECU Firmware, OTA, V2X, or Mixed)",
            "  - Version, Manufacturer, and Description (optional)",
            "  - Source Code Path: Select the directory containing your source code (or provide Git repository URL)",
            "Click 'Create' to save the project"
        ]
        for step in create_steps:
            story.append(Paragraph(f"• {step}", normal_style))
        
        story.append(Paragraph("3.2 Project Configuration", heading2_style))
        story.append(Paragraph(
            "After creating a project, you can configure it by:",
            normal_style
        ))
        story.append(Paragraph(
            "• Setting the source code path (required for scans)",
            normal_style
        ))
        story.append(Paragraph(
            "• Linking Git repositories for version control integration",
            normal_style
        ))
        story.append(Paragraph(
            "• Adding project metadata and documentation",
            normal_style
        ))
        
        story.append(Paragraph("3.3 Viewing Project Details", heading2_style))
        story.append(Paragraph(
            "Click on any project from the Projects list to view detailed information including:",
            normal_style
        ))
        story.append(Paragraph(
            "• Project metadata and configuration",
            normal_style
        ))
        story.append(Paragraph(
            "• Associated scans and their results",
            normal_style
        ))
        story.append(Paragraph(
            "• Vulnerabilities found in the project",
            normal_style
        ))
        story.append(Paragraph(
            "• Threats identified through TARA analysis",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance status and checks",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 4. Security Scanning
        story.append(Paragraph("4. Security Scanning", heading1_style))
        
        story.append(Paragraph("4.1 Static Code Analysis", heading2_style))
        story.append(Paragraph(
            "Static Code Analysis scans your source code for security vulnerabilities without executing it. "
            "The scanner supports:",
            normal_style
        ))
        story.append(Paragraph(
            "• AUTOSAR Classic and Adaptive patterns",
            normal_style
        ))
        story.append(Paragraph(
            "• ROS2 security patterns",
            normal_style
        ))
        story.append(Paragraph(
            "• General secure coding practices",
            normal_style
        ))
        story.append(Paragraph(
            "• Integration with Bandit for Python code analysis",
            normal_style
        ))
        story.append(Paragraph(
            "To start a static code scan:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the project detail page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Go to the Scans tab",
            normal_style
        ))
        story.append(Paragraph(
            "3. Click 'Start New Scan'",
            normal_style
        ))
        story.append(Paragraph(
            "4. Select 'Static Code Analysis' as the scan type",
            normal_style
        ))
        story.append(Paragraph(
            "5. Ensure the source code path is configured",
            normal_style
        ))
        story.append(Paragraph(
            "6. Click 'Start Scan'",
            normal_style
        ))
        
        story.append(Paragraph("4.2 Firmware Analysis", heading2_style))
        story.append(Paragraph(
            "Firmware Analysis examines binary firmware images for:",
            normal_style
        ))
        story.append(Paragraph(
            "• Integrity verification",
            normal_style
        ))
        story.append(Paragraph(
            "• Hardcoded secrets and credentials",
            normal_style
        ))
        story.append(Paragraph(
            "• Versioning and update mechanisms",
            normal_style
        ))
        story.append(Paragraph(
            "• Cryptographic key management",
            normal_style
        ))
        
        story.append(Paragraph("4.3 Runtime & Behavioral Analysis", heading2_style))
        story.append(Paragraph(
            "Runtime analysis monitors system behavior during execution to detect:",
            normal_style
        ))
        story.append(Paragraph(
            "• Anomalous behavior patterns",
            normal_style
        ))
        story.append(Paragraph(
            "• ROS2/DDS communication security issues",
            normal_style
        ))
        story.append(Paragraph(
            "• Performance and resource usage anomalies",
            normal_style
        ))
        
        story.append(Paragraph("4.4 Automated TARA & Threat Modeling", heading2_style))
        story.append(Paragraph(
            "The platform automatically performs Threat Analysis and Risk Assessment (TARA) based on "
            "ISO/SAE 21434. This includes:",
            normal_style
        ))
        story.append(Paragraph(
            "• Automatic threat identification from vulnerabilities",
            normal_style
        ))
        story.append(Paragraph(
            "• Risk scoring and prioritization",
            normal_style
        ))
        story.append(Paragraph(
            "• Attack path generation",
            normal_style
        ))
        story.append(Paragraph(
            "• Mitigation strategy recommendations",
            normal_style
        ))
        
        story.append(Paragraph("4.5 Cloud & Backend Security", heading2_style))
        story.append(Paragraph(
            "Scans cloud infrastructure and backend services for security misconfigurations, "
            "insecure APIs, and compliance violations.",
            normal_style
        ))
        
        story.append(Paragraph("4.6 AI / Autonomous Security", heading2_style))
        story.append(Paragraph(
            "Analyzes AI/ML models and autonomous driving systems for security vulnerabilities, "
            "adversarial attack vectors, and model integrity issues.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 5. Vulnerability Management
        story.append(Paragraph("5. Vulnerability Management", heading1_style))
        
        story.append(Paragraph("5.1 Viewing Vulnerabilities", heading2_style))
        story.append(Paragraph(
            "The Vulnerabilities page displays all security issues found across your projects. You can:",
            normal_style
        ))
        story.append(Paragraph(
            "• Filter by severity (Critical, High, Medium, Low)",
            normal_style
        ))
        story.append(Paragraph(
            "• Filter by project",
            normal_style
        ))
        story.append(Paragraph(
            "• Filter by status (Open, Remediated, Mitigated)",
            normal_style
        ))
        story.append(Paragraph(
            "• Sort by CVSS score, date, or severity",
            normal_style
        ))
        
        story.append(Paragraph("5.2 Vulnerability Details", heading2_style))
        story.append(Paragraph(
            "Click on any vulnerability to view detailed information:",
            normal_style
        ))
        story.append(Paragraph(
            "• Full description and attack scenario",
            normal_style
        ))
        story.append(Paragraph(
            "• Impact assessment",
            normal_style
        ))
        story.append(Paragraph(
            "• CWE/CVE mappings",
            normal_style
        ))
        story.append(Paragraph(
            "• File location and line numbers",
            normal_style
        ))
        story.append(Paragraph(
            "• AI-generated explanations",
            normal_style
        ))
        story.append(Paragraph(
            "• Associated remediations",
            normal_style
        ))
        
        story.append(Paragraph("5.3 Generating Remediations", heading2_style))
        story.append(Paragraph(
            "To generate a remediation for a vulnerability:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the vulnerability detail page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Click 'Generate Remediation'",
            normal_style
        ))
        story.append(Paragraph(
            "3. A dialog will open showing the generated remediation with:",
            normal_style
        ))
        story.append(Paragraph(
            "   - Code diff showing the fix",
            normal_style
        ))
        story.append(Paragraph(
            "   - Generated code",
            normal_style
        ))
        story.append(Paragraph(
            "   - Policy and configuration changes",
            normal_style
        ))
        story.append(Paragraph(
            "   - OTA strategy (if applicable)",
            normal_style
        ))
        story.append(Paragraph(
            "4. Click 'View Full Details' to see the complete remediation",
            normal_style
        ))
        
        story.append(Paragraph("5.4 Applying Fixes", heading2_style))
        story.append(Paragraph(
            "To apply a remediation:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the Remediations page or vulnerability detail",
            normal_style
        ))
        story.append(Paragraph(
            "2. Review the generated fix carefully",
            normal_style
        ))
        story.append(Paragraph(
            "3. Click 'Apply Remediation' (may require approval for safety-critical systems)",
            normal_style
        ))
        story.append(Paragraph(
            "4. The system will automatically verify the fix with a regression scan",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 6. Threat Modeling
        story.append(Paragraph("6. Threat Modeling", heading1_style))
        
        story.append(Paragraph("6.1 TARA Analysis", heading2_style))
        story.append(Paragraph(
            "Threat Analysis and Risk Assessment (TARA) is performed automatically when you:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the Threats page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Select a project",
            normal_style
        ))
        story.append(Paragraph(
            "3. Click 'Analyze Threats'",
            normal_style
        ))
        story.append(Paragraph(
            "The system will generate threats based on identified vulnerabilities, scan results, "
            "and project configuration. Each threat includes:",
            normal_style
        ))
        story.append(Paragraph(
            "• Threat level (Critical, High, Medium, Low)",
            normal_style
        ))
        story.append(Paragraph(
            "• Damage scenario",
            normal_style
        ))
        story.append(Paragraph(
            "• Attack path",
            normal_style
        ))
        story.append(Paragraph(
            "• Risk score",
            normal_style
        ))
        story.append(Paragraph(
            "• Affected components",
            normal_style
        ))
        story.append(Paragraph(
            "• Mitigation strategies",
            normal_style
        ))
        
        story.append(Paragraph("6.2 Threat Details", heading2_style))
        story.append(Paragraph(
            "Click on any threat to view comprehensive details including AI explanations, "
            "automotive attack scenarios, and compliance mappings.",
            normal_style
        ))
        
        story.append(Paragraph("6.3 Attack Trees", heading2_style))
        story.append(Paragraph(
            "The platform automatically generates attack trees showing how threats can be exploited. "
            "These are integrated into cybersecurity cases for compliance evidence.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 7. Compliance Management
        story.append(Paragraph("7. Compliance Management", heading1_style))
        
        story.append(Paragraph("7.1 Compliance Standards", heading2_style))
        story.append(Paragraph(
            f"{self.product_name} supports multiple automotive cybersecurity standards:",
            normal_style
        ))
        story.append(Paragraph(
            "• ISO/SAE 21434: Road vehicles — Cybersecurity engineering",
            normal_style
        ))
        story.append(Paragraph(
            "• UNECE R155: Cybersecurity and cybersecurity management system (CSMS)",
            normal_style
        ))
        story.append(Paragraph(
            "• UNECE R156: Software update and software update management system (SUMS)",
            normal_style
        ))
        story.append(Paragraph(
            "• AUTOSAR Security: AUTOSAR security specifications",
            normal_style
        ))
        story.append(Paragraph(
            "• NIST Cybersecurity Framework: General cybersecurity controls",
            normal_style
        ))
        
        story.append(Paragraph("7.2 Compliance Checks", heading2_style))
        story.append(Paragraph(
            "The Compliance page shows:",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance scorecards for each standard",
            normal_style
        ))
        story.append(Paragraph(
            "• Detailed compliance checks with status (Compliant, Non-Compliant, Partial)",
            normal_style
        ))
        story.append(Paragraph(
            "• Clause-level mappings from vulnerabilities to compliance requirements",
            normal_style
        ))
        story.append(Paragraph(
            "• Evidence linking to work products and scans",
            normal_style
        ))
        
        story.append(Paragraph("7.3 Compliance Reports", heading2_style))
        story.append(Paragraph(
            "Generate comprehensive compliance reports:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the Compliance page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Select a project",
            normal_style
        ))
        story.append(Paragraph(
            "3. Click 'Generate Compliance Report'",
            normal_style
        ))
        story.append(Paragraph(
            "4. Select the standard(s) and format (PDF or Excel)",
            normal_style
        ))
        story.append(Paragraph(
            "5. Download the report",
            normal_style
        ))
        story.append(Paragraph(
            "Reports include detailed non-compliance issues, remediation guidance, and evidence artifacts.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 8. Remediation & Self-Healing
        story.append(Paragraph("8. Remediation & Self-Healing", heading1_style))
        
        story.append(Paragraph("8.1 Remediation Generation", heading2_style))
        story.append(Paragraph(
            "The platform can automatically generate code fixes for identified vulnerabilities using:",
            normal_style
        ))
        story.append(Paragraph(
            "• Rule-based fix templates for common patterns",
            normal_style
        ))
        story.append(Paragraph(
            "• LLM-powered fix generation with confidence scoring",
            normal_style
        ))
        story.append(Paragraph(
            "• ISO/SAE 21434 compliance mapping",
            normal_style
        ))
        story.append(Paragraph(
            "• Safety-case justification",
            normal_style
        ))
        
        story.append(Paragraph("8.2 Auto-Patch Proposals", heading2_style))
        story.append(Paragraph(
            "Generated patches include:",
            normal_style
        ))
        story.append(Paragraph(
            "• Unified diff showing changes",
            normal_style
        ))
        story.append(Paragraph(
            "• Original and fixed code snippets",
            normal_style
        ))
        story.append(Paragraph(
            "• Policy and configuration changes",
            normal_style
        ))
        story.append(Paragraph(
            "• Confidence scores (only applied if above threshold)",
            normal_style
        ))
        
        story.append(Paragraph("8.3 Fix Verification", heading2_style))
        story.append(Paragraph(
            "After applying a fix, the system automatically:",
            normal_style
        ))
        story.append(Paragraph(
            "• Runs a regression scan to verify the fix",
            normal_style
        ))
        story.append(Paragraph(
            "• Checks that the original issue is resolved",
            normal_style
        ))
        story.append(Paragraph(
            "• Verifies no new critical issues were introduced",
            normal_style
        ))
        story.append(Paragraph(
            "• Updates vulnerability status to 'Remediated' if verified",
            normal_style
        ))
        
        story.append(Paragraph("8.4 OTA Rollback Orchestration", heading2_style))
        story.append(Paragraph(
            "For OTA-related vulnerabilities, the platform can generate rollback strategies including:",
            normal_style
        ))
        story.append(Paragraph(
            "• Rollback plans with safety checks",
            normal_style
        ))
        story.append(Paragraph(
            "• Staged rollout strategies",
            normal_style
        ))
        story.append(Paragraph(
            "• Evidence logging for compliance",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 9. Cybersecurity Cases
        story.append(Paragraph("9. Cybersecurity Cases", heading1_style))
        
        story.append(Paragraph("9.1 Creating Cases", heading2_style))
        story.append(Paragraph(
            "Cybersecurity cases provide structured argumentation for security claims:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the Cases page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Click 'Create New Case'",
            normal_style
        ))
        story.append(Paragraph(
            "3. Select the project and target standard",
            normal_style
        ))
        story.append(Paragraph(
            "4. Provide case title and description",
            normal_style
        ))
        story.append(Paragraph(
            "5. The system will automatically generate argumentation structure",
            normal_style
        ))
        
        story.append(Paragraph("9.2 Linking Work Products", heading2_style))
        story.append(Paragraph(
            "Link evidence to your case:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Open the case detail page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Click 'Link Work Product'",
            normal_style
        ))
        story.append(Paragraph(
            "3. Select from available work products (scans, remediations, compliance checks)",
            normal_style
        ))
        story.append(Paragraph(
            "4. The work product will be linked as evidence",
            normal_style
        ))
        
        story.append(Paragraph("9.3 Case Export", heading2_style))
        story.append(Paragraph(
            "Export cybersecurity cases for audit purposes. Cases include all linked evidence, "
            "argumentation trees, and compliance mappings.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 10. Security Plans
        story.append(Paragraph("10. Security Plans", heading1_style))
        
        story.append(Paragraph("10.1 Plan Generation", heading2_style))
        story.append(Paragraph(
            "Generate cybersecurity plans with:",
            normal_style
        ))
        story.append(Paragraph(
            "• Item relevance determination",
            normal_style
        ))
        story.append(Paragraph(
            "• Activity planning and scheduling",
            normal_style
        ))
        story.append(Paragraph(
            "• Responsibility assignment",
            normal_style
        ))
        story.append(Paragraph(
            "• Work product tracking",
            normal_style
        ))
        story.append(Paragraph(
            "Note: Duplicate plans for the same project are not allowed.",
            normal_style
        ))
        
        story.append(Paragraph("10.2 Work Product Tracking", heading2_style))
        story.append(Paragraph(
            "Plans automatically track work products (WP-01 to WP-12 per ISO 21434) and their completion status.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 11. Quantum-Ready Crypto Suite
        story.append(Paragraph("11. Quantum-Ready Crypto Suite", heading1_style))
        
        story.append(Paragraph("11.1 Crypto Inventory Scanner", heading2_style))
        story.append(Paragraph(
            "The crypto inventory scanner detects cryptographic algorithm usage in:",
            normal_style
        ))
        story.append(Paragraph(
            "• C/C++ code (OpenSSL, mbedTLS, wolfSSL)",
            normal_style
        ))
        story.append(Paragraph(
            "• Python code (cryptography, PyOpenSSL)",
            normal_style
        ))
        story.append(Paragraph(
            "• Configuration files",
            normal_style
        ))
        story.append(Paragraph(
            "Generates a Crypto-BOM (Bill of Materials) with algorithm details, key sizes, curves, and usage context.",
            normal_style
        ))
        
        story.append(Paragraph("11.2 PQC Policy Engine", heading2_style))
        story.append(Paragraph(
            "Post-Quantum Cryptography (PQC) policies:",
            normal_style
        ))
        story.append(Paragraph(
            "• CLASSIC: Traditional cryptography only",
            normal_style
        ))
        story.append(Paragraph(
            "• HYBRID: Traditional + PQC algorithms",
            normal_style
        ))
        story.append(Paragraph(
            "• PQC: Post-quantum cryptography only",
            normal_style
        ))
        story.append(Paragraph(
            "Policies are mapped to contexts: OTA, V2X messaging, TLS, provisioning, etc.",
            normal_style
        ))
        
        story.append(Paragraph("11.3 Self-Healing Rules", heading2_style))
        story.append(Paragraph(
            "For quantum-weak findings, the system generates:",
            normal_style
        ))
        story.append(Paragraph(
            "• Hybrid crypto migration suggestions (e.g., ECDHE + ML-KEM)",
            normal_style
        ))
        story.append(Paragraph(
            "• Signing algorithm upgrades (e.g., ECDSA + ML-DSA)",
            normal_style
        ))
        story.append(Paragraph(
            "• Configuration updates and test cases",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 12. Reports
        story.append(Paragraph("12. Reports", heading1_style))
        
        story.append(Paragraph("12.1 Comprehensive Reports", heading2_style))
        story.append(Paragraph(
            "Generate comprehensive PDF reports including:",
            normal_style
        ))
        story.append(Paragraph(
            "• Executive summary",
            normal_style
        ))
        story.append(Paragraph(
            "• Project information",
            normal_style
        ))
        story.append(Paragraph(
            "• Vulnerability analysis",
            normal_style
        ))
        story.append(Paragraph(
            "• Threat assessment",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance status",
            normal_style
        ))
        story.append(Paragraph(
            "• Risk heatmap (optional)",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance scorecard (optional)",
            normal_style
        ))
        
        story.append(Paragraph("12.2 Compliance Reports", heading2_style))
        story.append(Paragraph(
            "Generate detailed compliance reports in PDF or Excel format showing:",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance scores per standard",
            normal_style
        ))
        story.append(Paragraph(
            "• Non-compliant items with detailed explanations",
            normal_style
        ))
        story.append(Paragraph(
            "• Remediation guidance for each gap",
            normal_style
        ))
        story.append(Paragraph(
            "• Evidence artifacts and work product links",
            normal_style
        ))
        
        story.append(Paragraph("12.3 Risk Heatmaps", heading2_style))
        story.append(Paragraph(
            "Visual risk heatmaps show vulnerability distribution across projects, helping prioritize "
            "remediation efforts.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 13. User Management
        story.append(Paragraph("13. User Management", heading1_style))
        
        story.append(Paragraph("13.1 User Roles", heading2_style))
        story.append(Paragraph(
            f"{self.product_name} includes predefined roles for automotive cybersecurity:",
            normal_style
        ))
        role_descriptions = [
            "Admin: Full system access and user management",
            "Security Analyst: Security analysis and vulnerability management",
            "Auditor: Read-only access for compliance auditing",
            "Viewer: Basic read-only access",
            "TARA Analyst: Threat modeling and TARA analysis",
            "Penetration Tester: Security testing and validation",
            "Compliance Officer: Compliance management and reporting",
            "Remediation Engineer: Fix generation and application",
            "Security Architect: System design and architecture review",
            "Project Manager: Project oversight and coordination"
        ]
        for role in role_descriptions:
            story.append(Paragraph(f"• {role}", normal_style))
        
        story.append(Paragraph("13.2 Creating Users", heading2_style))
        story.append(Paragraph(
            "Administrators can create users:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to User Management (Admin only)",
            normal_style
        ))
        story.append(Paragraph(
            "2. Click 'Create User'",
            normal_style
        ))
        story.append(Paragraph(
            "3. Fill in user details and assign roles",
            normal_style
        ))
        story.append(Paragraph(
            "4. Set password or send invitation",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 14. Document Management
        story.append(Paragraph("14. Document Management", heading1_style))
        
        story.append(Paragraph("14.1 Uploading Documents", heading2_style))
        story.append(Paragraph(
            "Upload compliance documents:",
            normal_style
        ))
        story.append(Paragraph(
            "1. Navigate to the Documents page",
            normal_style
        ))
        story.append(Paragraph(
            "2. Click 'Upload Document'",
            normal_style
        ))
        story.append(Paragraph(
            "3. Select file and provide metadata (title, type, status, project)",
            normal_style
        ))
        story.append(Paragraph(
            "4. Link to compliance standards if applicable",
            normal_style
        ))
        story.append(Paragraph(
            "5. Upload the document",
            normal_style
        ))
        
        story.append(Paragraph("14.2 Document Organization", heading2_style))
        story.append(Paragraph(
            "Documents are organized by:",
            normal_style
        ))
        story.append(Paragraph(
            "• Project",
            normal_style
        ))
        story.append(Paragraph(
            "• Document type (Policy, Procedure, Evidence, etc.)",
            normal_style
        ))
        story.append(Paragraph(
            "• Status (Draft, Review, Approved, Archived)",
            normal_style
        ))
        story.append(Paragraph(
            "• Compliance standard",
            normal_style
        ))
        story.append(Paragraph(
            "All documents are stored with SHA-256 hash for integrity verification.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 15. Global Threat Intelligence
        story.append(Paragraph("15. Global Threat Intelligence", heading1_style))
        
        story.append(Paragraph("15.1 Viewing Global Threats", heading2_style))
        story.append(Paragraph(
            "The Dashboard displays the latest global automotive threats from NVD (National Vulnerability Database):",
            normal_style
        ))
        story.append(Paragraph(
            "• Real-time CVE feeds filtered for automotive-related threats",
            normal_style
        ))
        story.append(Paragraph(
            "• Threat cards showing severity, description, and source",
            normal_style
        ))
        story.append(Paragraph(
            "• Click on any threat card to view detailed information",
            normal_style
        ))
        story.append(Paragraph(
            "• 'View on NVD' button to access official CVE details",
            normal_style
        ))
        
        story.append(Paragraph("15.2 Threat Analytics", heading2_style))
        story.append(Paragraph(
            "The Dashboard includes analytics graphs:",
            normal_style
        ))
        story.append(Paragraph(
            "• Threat Severity Distribution (pie chart)",
            normal_style
        ))
        story.append(Paragraph(
            "• CVSS Score Distribution (bar chart)",
            normal_style
        ))
        story.append(Paragraph(
            "• Threats Over Time (line chart showing last 30 days)",
            normal_style
        ))
        story.append(Paragraph(
            "• Threat Categories (horizontal bar chart)",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 16. Best Practices
        story.append(Paragraph("16. Best Practices", heading1_style))
        
        best_practices = [
            "Regular Scanning: Run scans regularly, especially after code changes or updates",
            "Prioritize Critical Issues: Address critical and high-severity vulnerabilities first",
            "Review Remediations: Always review auto-generated fixes before applying in production",
            "Compliance Tracking: Regularly check compliance status and address gaps",
            "Document Management: Keep all compliance documents organized and up-to-date",
            "Threat Modeling: Perform TARA analysis early in the development lifecycle",
            "Regression Testing: Always run regression scans after applying fixes",
            "Access Control: Use appropriate roles and limit admin access",
            "Evidence Collection: Link work products to cybersecurity cases for audit readiness",
            "Global Threats: Monitor global threat intelligence for emerging automotive vulnerabilities"
        ]
        
        for practice in best_practices:
            story.append(Paragraph(f"• {practice}", normal_style))
        
        story.append(PageBreak())
        
        # 17. Troubleshooting
        story.append(Paragraph("17. Troubleshooting", heading1_style))
        
        story.append(Paragraph("Common Issues and Solutions", heading2_style))
        
        story.append(Paragraph("Issue: Scan fails to start", heading3_style))
        story.append(Paragraph(
            "Solution: Verify that the source code path is correctly configured and accessible. "
            "Check that the path exists and has proper read permissions.",
            normal_style
        ))
        
        story.append(Paragraph("Issue: No vulnerabilities found", heading3_style))
        story.append(Paragraph(
            "Solution: Ensure the source code path points to actual source files. Verify that "
            "the project type and platform type are correctly configured.",
            normal_style
        ))
        
        story.append(Paragraph("Issue: Remediation generation fails", heading3_style))
        story.append(Paragraph(
            "Solution: Check that the vulnerability has sufficient detail (file path, line number). "
            "Verify LLM configuration if using AI-powered remediation.",
            normal_style
        ))
        
        story.append(Paragraph("Issue: Compliance reports are empty", heading3_style))
        story.append(Paragraph(
            "Solution: Ensure that scans have been run and vulnerabilities have been mapped to "
            "compliance clauses. Check that the project has associated security findings.",
            normal_style
        ))
        
        story.append(Paragraph("Issue: API errors (500 Internal Server Error)", heading3_style))
        story.append(Paragraph(
            "Solution: Check backend logs for detailed error messages. Verify database connectivity "
            "and that all required services are running.",
            normal_style
        ))
        
        story.append(PageBreak())
        
        # 18. Support & Contact
        story.append(Paragraph("18. Support & Contact", heading1_style))
        
        story.append(Paragraph(
            f"For support, questions, or feature requests, please contact {self.company_name}:",
            normal_style
        ))
        story.append(Spacer(1, 0.2*inch))
        
        contact_info = [
            ["Website:", "https://daifend.ai"],
            ["Email:", "contact@daifend.ai"],
            ["Company:", f"{self.company_name}"],
        ]
        
        contact_table = Table(contact_info, colWidths=[1.5*inch, 4*inch])
        contact_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#1a1a1a')),
            ('ALIGN', (0, 0), (0, -1), 'LEFT'),
            ('ALIGN', (1, 0), (1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('LEFTPADDING', (0, 0), (-1, -1), 5),
            ('RIGHTPADDING', (0, 0), (-1, -1), 5),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        story.append(contact_table)
        
        story.append(Spacer(1, 0.3*inch))
        story.append(Paragraph(
            f"© {self.current_year} {self.company_name}. All rights reserved.",
            ParagraphStyle(
                'FooterCopyright',
                parent=styles['Normal'],
                fontSize=9,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER,
                spaceAfter=5
            )
        ))
        story.append(Paragraph(
            f"{self.product_name}™ and Daifend™ are trademarks of {self.company_name}.",
            ParagraphStyle(
                'FooterTrademark',
                parent=styles['Normal'],
                fontSize=8,
                textColor=colors.HexColor('#64748B'),
                alignment=TA_CENTER
            )
        ))
        
        # Build PDF
        doc.build(story, onFirstPage=self._add_header_footer, onLaterPages=self._add_header_footer)
        
        return str(filepath)
    
    def _add_header_footer(self, canvas_obj, doc):
        """Add header and footer to each page."""
        canvas_obj.saveState()
        
        # Header
        canvas_obj.setFont('Helvetica-Bold', 10)
        canvas_obj.setFillColor(colors.HexColor('#3B82F6'))
        canvas_obj.drawString(72, 750, f"{self.product_name} User Manual")
        
        # Footer
        canvas_obj.setFont('Helvetica', 8)
        canvas_obj.setFillColor(colors.HexColor('#64748B'))
        canvas_obj.drawCentredString(letter[0]/2, 30, f"Page {canvas_obj.getPageNumber()}")
        canvas_obj.drawString(72, 30, f"© {self.current_year} {self.company_name}")
        
        canvas_obj.restoreState()

