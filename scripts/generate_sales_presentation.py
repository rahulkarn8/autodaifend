#!/usr/bin/env python3
"""
Generate sales PowerPoint presentation for Auto Daifend platform.
"""

from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.dml.color import RGBColor
from pathlib import Path

def create_sales_presentation(output_file):
    """Create comprehensive sales presentation."""
    
    # Create presentation
    prs = Presentation()
    prs.slide_width = Inches(10)
    prs.slide_height = Inches(7.5)
    
    # Define colors (Daifend brand colors)
    primary_blue = RGBColor(46, 107, 196)  # #2E6BC4
    light_blue = RGBColor(74, 144, 226)    # #4A90E2
    accent_teal = RGBColor(6, 167, 125)     # #06A77D
    dark_bg = RGBColor(20, 25, 43)          # #14192B
    text_white = RGBColor(255, 255, 255)
    text_gray = RGBColor(200, 200, 200)
    
    # Slide 1: Title Slide
    slide = prs.slides.add_slide(prs.slide_layouts[6])  # Blank layout
    background = slide.background
    fill = background.fill
    fill.solid()
    fill.fore_color.rgb = dark_bg
    
    # Title
    left = Inches(1)
    top = Inches(2)
    width = Inches(8)
    height = Inches(1.5)
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.text = "Auto Daifend"
    p = tf.paragraphs[0]
    p.font.size = Pt(60)
    p.font.bold = True
    p.font.color.rgb = text_white
    p.alignment = PP_ALIGN.CENTER
    
    # Subtitle
    top = Inches(3.8)
    height = Inches(0.8)
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.text = "Automotive Cybersecurity Platform"
    p = tf.paragraphs[0]
    p.font.size = Pt(28)
    p.font.color.rgb = light_blue
    p.alignment = PP_ALIGN.CENTER
    
    # Tagline
    top = Inches(5.5)
    height = Inches(0.6)
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.text = "Comprehensive Security Analysis | Automated Compliance | Self-Healing Protection"
    p = tf.paragraphs[0]
    p.font.size = Pt(14)
    p.font.color.rgb = text_gray
    p.alignment = PP_ALIGN.CENTER
    
    # Slide 2: The Challenge
    slide = prs.slides.add_slide(prs.slide_layouts[1])  # Title and Content
    title = slide.shapes.title
    title.text = "The Automotive Cybersecurity Challenge"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    tf.text = "Modern vehicles face unprecedented cybersecurity threats"
    p = tf.paragraphs[0]
    p.font.size = Pt(18)
    p.font.bold = True
    
    bullets = [
        "🚗 100+ ECUs per vehicle with complex attack surfaces",
        "📡 V2X, OTA, and connected services expand attack vectors",
        "⚖️ Strict compliance requirements (ISO 21434, UNECE R155/R156)",
        "🔍 Manual security analysis is time-consuming and error-prone",
        "🛠️ Lack of automated remediation slows response times",
        "📊 Need for audit-ready evidence and reporting"
    ]
    
    for bullet in bullets:
        p = tf.add_paragraph()
        p.text = bullet
        p.font.size = Pt(16)
        p.level = 0
        p.space_after = Pt(12)
    
    # Slide 3: The Solution
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Auto Daifend: Your Complete Solution"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    tf.text = "Production-grade platform for comprehensive automotive cybersecurity"
    p = tf.paragraphs[0]
    p.font.size = Pt(18)
    p.font.bold = True
    
    bullets = [
        "🔍 Deep Security Analysis: Static & dynamic analysis for all automotive platforms",
        "🤖 AI-Powered Threat Modeling: Automated TARA and attack tree generation",
        "✅ Automated Compliance: ISO/SAE 21434, UNECE R155/R156, AUTOSAR, NIST",
        "🔧 Self-Healing Security: Automated remediation code generation",
        "📊 Executive Reporting: Risk heatmaps, compliance scorecards, PDF reports",
        "🔐 Enterprise Security: Zero trust, RBAC, complete audit logging"
    ]
    
    for bullet in bullets:
        p = tf.add_paragraph()
        p.text = bullet
        p.font.size = Pt(16)
        p.level = 0
        p.space_after = Pt(12)
    
    # Slide 4: Key Features
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Comprehensive Feature Set"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    features = [
        "🔬 Multi-Platform Scanning: AUTOSAR Classic/Adaptive, ROS2, ECU firmware, OTA, V2X",
        "🛡️ Vulnerability Management: CVSS scoring, CWE/CVE mapping, AI explanations",
        "🎯 Threat Analysis (TARA): Automated risk assessment with attack path generation",
        "📋 Compliance Engine: Clause-level mapping with evidence collection",
        "🔧 Self-Healing: AI-generated code fixes with auto-verification",
        "📈 Quantum-Ready Crypto: Post-quantum cryptography inventory & migration",
        "📑 Case Builder: Structured argumentation for compliance audits",
        "📅 Plan Generator: Automated cybersecurity plan generation"
    ]
    
    for feature in features:
        p = tf.add_paragraph()
        p.text = feature
        p.font.size = Pt(15)
        p.level = 0
        p.space_after = Pt(10)
    
    # Slide 5: Platform Support
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Multi-Platform Support"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    platforms = [
        "🚗 AUTOSAR Classic: Legacy ECU security analysis",
        "⚡ AUTOSAR Adaptive: Modern high-performance computing platforms",
        "🤖 ROS2: Robot Operating System security patterns",
        "💾 ECU Firmware: Binary analysis and integrity verification",
        "📡 OTA Updates: Secure update mechanism validation",
        "🌐 V2X Communications: Vehicle-to-everything security analysis"
    ]
    
    for platform in platforms:
        p = tf.add_paragraph()
        p.text = platform
        p.font.size = Pt(18)
        p.level = 0
        p.space_after = Pt(14)
    
    # Slide 6: Compliance Standards
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Automated Compliance Checking"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    standards = [
        "✅ ISO/SAE 21434: Road vehicles — Cybersecurity engineering",
        "✅ UNECE R155: Cybersecurity Management System (CSMS)",
        "✅ UNECE R156: Software Update Management System (SUMS)",
        "✅ AUTOSAR Security: AUTOSAR security guidelines",
        "✅ NIST CSF: NIST Cybersecurity Framework",
        "📊 Clause-level mapping with evidence collection",
        "📈 Automated compliance scorecards and reporting"
    ]
    
    for standard in standards:
        p = tf.add_paragraph()
        p.text = standard
        p.font.size = Pt(18)
        p.level = 0
        p.space_after = Pt(12)
    
    # Slide 7: Self-Healing Engine
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "AI-Powered Self-Healing Security"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    healing_features = [
        "🤖 AI-Generated Code Fixes: Automated secure code replacements",
        "🔒 Policy Hardening: Security policy recommendations",
        "🔄 OTA Rollback: Safe rollback procedures for vulnerable updates",
        "🛡️ Isolation Strategies: Network and process isolation recommendations",
        "✅ Auto-Verification: Automatic re-scanning to verify fixes",
        "🔐 Safety Approval Gates: Human-in-loop for critical fixes",
        "📝 Evidence Auto-Logging: Complete audit trail"
    ]
    
    for feature in healing_features:
        p = tf.add_paragraph()
        p.text = feature
        p.font.size = Pt(16)
        p.level = 0
        p.space_after = Pt(10)
    
    # Slide 8: Advanced Features
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Advanced Capabilities"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    advanced = [
        "🔐 Quantum-Ready Crypto Suite: Post-quantum cryptography inventory & migration",
        "📋 Cybersecurity Case Builder: Structured argumentation for compliance audits",
        "📅 Plan Generator: Automated cybersecurity plan generation with work-product tracking",
        "🧠 Explainable AI: Plain English risk explanations and attack scenarios",
        "📊 Executive Dashboards: Real-time risk heatmaps and compliance scorecards",
        "🔍 Complete Audit Trail: Forensic-ready logging for compliance and investigations"
    ]
    
    for item in advanced:
        p = tf.add_paragraph()
        p.text = item
        p.font.size = Pt(16)
        p.level = 0
        p.space_after = Pt(10)
    
    # Slide 9: Use Cases
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Key Use Cases"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    use_cases = [
        "🚗 OEMs: End-to-end security analysis for new vehicle platforms",
        "🔧 Tier 1 Suppliers: Security validation for ECU firmware and software",
        "📡 V2X Providers: Communication security analysis and compliance",
        "🔄 OTA Providers: Secure update mechanism validation",
        "✅ Compliance Teams: Automated compliance checking and evidence collection",
        "🔍 Security Teams: Threat modeling and vulnerability management"
    ]
    
    for use_case in use_cases:
        p = tf.add_paragraph()
        p.text = use_case
        p.font.size = Pt(18)
        p.level = 0
        p.space_after = Pt(14)
    
    # Slide 10: Benefits
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Key Benefits"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    benefits = [
        "⚡ Faster Time-to-Market: Automated analysis reduces manual effort by 80%",
        "💰 Cost Reduction: Automated remediation reduces security fix costs",
        "✅ Compliance Ready: Automated compliance checking with audit-ready evidence",
        "🛡️ Enhanced Security: AI-powered threat modeling identifies risks early",
        "📊 Better Visibility: Executive dashboards provide real-time security posture",
        "🔧 Self-Healing: Automated fixes reduce response time from days to hours"
    ]
    
    for benefit in benefits:
        p = tf.add_paragraph()
        p.text = benefit
        p.font.size = Pt(18)
        p.level = 0
        p.space_after = Pt(14)
    
    # Slide 11: Architecture
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Enterprise-Grade Architecture"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    arch_points = [
        "🏗️ Microservices Architecture: Scalable and modular design",
        "🔐 Zero Trust Security: All services authenticated and authorized",
        "📊 Pluggable Scanners: Easy to add custom security rules",
        "☁️ Cloud-Ready: Kubernetes deployment with horizontal scaling",
        "💾 Enterprise Database: PostgreSQL with Redis caching",
        "🔒 RBAC: Role-based access control (Admin, Analyst, Auditor, Viewer)",
        "📝 Complete Audit Logging: Forensic-ready trail for compliance"
    ]
    
    for point in arch_points:
        p = tf.add_paragraph()
        p.text = point
        p.font.size = Pt(16)
        p.level = 0
        p.space_after = Pt(10)
    
    # Slide 12: Competitive Advantages
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Why Auto Daifend?"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    advantages = [
        "🎯 Automotive-Focused: Built specifically for automotive platforms",
        "🤖 AI-Powered: Advanced threat modeling and automated remediation",
        "✅ Compliance-First: Automated compliance with clause-level mapping",
        "🔧 Self-Healing: Unique automated fix generation and verification",
        "📊 Complete Solution: From scanning to reporting in one platform",
        "🔐 Quantum-Ready: Future-proof with post-quantum crypto support"
    ]
    
    for advantage in advantages:
        p = tf.add_paragraph()
        p.text = advantage
        p.font.size = Pt(18)
        p.level = 0
        p.space_after = Pt(14)
    
    # Slide 13: Next Steps
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    title = slide.shapes.title
    title.text = "Get Started Today"
    title.text_frame.paragraphs[0].font.size = Pt(44)
    title.text_frame.paragraphs[0].font.bold = True
    title.text_frame.paragraphs[0].font.color.rgb = primary_blue
    
    content = slide.placeholders[1]
    tf = content.text_frame
    
    steps = [
        "📞 Schedule a Demo: See Auto Daifend in action",
        "🧪 Free Trial: Test with your own projects",
        "📚 Documentation: Comprehensive guides and API docs",
        "👥 Expert Support: Dedicated security team assistance",
        "🚀 Quick Deployment: On-premise or cloud deployment",
        "📈 Continuous Updates: Regular feature releases"
    ]
    
    for step in steps:
        p = tf.add_paragraph()
        p.text = step
        p.font.size = Pt(20)
        p.level = 0
        p.space_after = Pt(16)
    
    # Slide 14: Contact
    slide = prs.slides.add_slide(prs.slide_layouts[6])  # Blank
    background = slide.background
    fill = background.fill
    fill.solid()
    fill.fore_color.rgb = dark_bg
    
    # Title
    left = Inches(1)
    top = Inches(2)
    width = Inches(8)
    height = Inches(1)
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    tf.text = "Contact Us"
    p = tf.paragraphs[0]
    p.font.size = Pt(48)
    p.font.bold = True
    p.font.color.rgb = text_white
    p.alignment = PP_ALIGN.CENTER
    
    # Contact info
    top = Inches(3.5)
    height = Inches(3)
    txBox = slide.shapes.add_textbox(left, top, width, height)
    tf = txBox.text_frame
    
    contact_info = [
        "🌐 www.Daifend.ai",
        "📧 info@daifend.ai",
        "📞 +1 (555) 123-4567",
        "",
        "Auto Daifend - Securing the Future of Mobility"
    ]
    
    for info in contact_info:
        p = tf.add_paragraph()
        p.text = info
        p.font.size = Pt(20) if info else Pt(10)
        p.font.color.rgb = light_blue if info else text_white
        p.alignment = PP_ALIGN.CENTER
        p.space_after = Pt(12)
    
    # Save presentation
    prs.save(output_file)
    print(f"✅ Sales presentation created: {output_file}")

if __name__ == '__main__':
    base_dir = Path(__file__).parent.parent
    output_file = base_dir / 'AutoDaifend_Sales_Presentation.pptx'
    
    print(f"📊 Creating sales presentation...")
    create_sales_presentation(output_file)
    print(f"✅ Sales presentation generated: {output_file}")

