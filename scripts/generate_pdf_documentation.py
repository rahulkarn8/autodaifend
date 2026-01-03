#!/usr/bin/env python3
"""
Generate comprehensive PDF documentation for Auto Daifend platform.
"""

import sys
import os
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle, Image
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.pdfgen import canvas
from reportlab.lib.utils import ImageReader
import re

def clean_markdown_text(text):
    """Remove markdown formatting for plain text."""
    # Remove code blocks
    text = re.sub(r'```[\s\S]*?```', '', text)
    # Remove inline code
    text = re.sub(r'`([^`]+)`', r'\1', text)
    # Remove links but keep text
    text = re.sub(r'\[([^\]]+)\]\([^\)]+\)', r'\1', text)
    # Remove bold/italic
    text = re.sub(r'\*\*([^\*]+)\*\*', r'\1', text)
    text = re.sub(r'\*([^\*]+)\*', r'\1', text)
    # Remove headers
    text = re.sub(r'^#+\s+', '', text, flags=re.MULTILINE)
    return text.strip()

def create_pdf_from_markdown(md_file, output_file):
    """Create PDF from markdown file."""
    
    # Read markdown file
    with open(md_file, 'r', encoding='utf-8') as f:
        content = f.read()
    
    # Create PDF document
    doc = SimpleDocTemplate(
        str(output_file),
        pagesize=A4,
        rightMargin=72,
        leftMargin=72,
        topMargin=72,
        bottomMargin=72
    )
    
    # Container for the 'Flowable' objects
    elements = []
    
    # Define styles
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#2E6BC4'),
        spaceAfter=30,
        alignment=TA_CENTER,
        fontName='Helvetica-Bold'
    )
    
    heading1_style = ParagraphStyle(
        'CustomHeading1',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=colors.HexColor('#2E6BC4'),
        spaceAfter=12,
        spaceBefore=20,
        fontName='Helvetica-Bold'
    )
    
    heading2_style = ParagraphStyle(
        'CustomHeading2',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor('#4A90E2'),
        spaceAfter=10,
        spaceBefore=16,
        fontName='Helvetica-Bold'
    )
    
    heading3_style = ParagraphStyle(
        'CustomHeading3',
        parent=styles['Heading3'],
        fontSize=12,
        textColor=colors.HexColor('#6BA3E8'),
        spaceAfter=8,
        spaceBefore=12,
        fontName='Helvetica-Bold'
    )
    
    normal_style = ParagraphStyle(
        'CustomNormal',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        spaceAfter=6,
        alignment=TA_JUSTIFY
    )
    
    code_style = ParagraphStyle(
        'CustomCode',
        parent=styles['Code'],
        fontSize=9,
        leading=12,
        fontName='Courier',
        backColor=colors.HexColor('#F5F5F5'),
        leftIndent=20,
        rightIndent=20,
        spaceAfter=10
    )
    
    # Parse markdown content
    lines = content.split('\n')
    i = 0
    
    # Add title page
    elements.append(Spacer(1, 2*inch))
    elements.append(Paragraph("Auto Daifend", title_style))
    elements.append(Spacer(1, 0.5*inch))
    elements.append(Paragraph("Comprehensive Platform Documentation", styles['Heading2']))
    elements.append(Spacer(1, 0.3*inch))
    elements.append(Paragraph("Automotive Cybersecurity Platform", styles['Normal']))
    elements.append(Spacer(1, 0.5*inch))
    elements.append(Paragraph("Version 1.0", styles['Normal']))
    elements.append(Paragraph("December 2025", styles['Normal']))
    elements.append(PageBreak())
    
    # Add table of contents placeholder
    elements.append(Paragraph("Table of Contents", heading1_style))
    elements.append(Spacer(1, 0.2*inch))
    
    toc_items = []
    current_section = None
    
    while i < len(lines):
        line = lines[i].strip()
        
        if not line:
            i += 1
            continue
        
        # Handle headers
        if line.startswith('#'):
            level = len(line) - len(line.lstrip('#'))
            text = line.lstrip('#').strip()
            
            if level == 1:
                if current_section:
                    elements.append(PageBreak())
                elements.append(Paragraph(text, heading1_style))
                toc_items.append((1, text))
                current_section = text
            elif level == 2:
                elements.append(Spacer(1, 0.1*inch))
                elements.append(Paragraph(text, heading2_style))
                toc_items.append((2, text))
            elif level == 3:
                elements.append(Spacer(1, 0.05*inch))
                elements.append(Paragraph(text, heading3_style))
                toc_items.append((3, text))
        
        # Handle code blocks
        elif line.startswith('```'):
            code_lines = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith('```'):
                code_lines.append(lines[i])
                i += 1
            if code_lines:
                code_text = '\n'.join(code_lines)
                elements.append(Paragraph(f'<font face="Courier" size="9">{code_text}</font>', code_style))
        
        # Handle lists
        elif line.startswith('- ') or line.startswith('* '):
            bullet_text = line[2:].strip()
            elements.append(Paragraph(f'• {bullet_text}', normal_style))
        
        # Handle numbered lists
        elif re.match(r'^\d+\.\s+', line):
            numbered_text = re.sub(r'^\d+\.\s+', '', line)
            elements.append(Paragraph(f'• {numbered_text}', normal_style))
        
        # Handle bold text
        elif '**' in line:
            # Simple bold handling
            text = line.replace('**', '')
            elements.append(Paragraph(f'<b>{text}</b>', normal_style))
        
        # Handle regular paragraphs
        else:
            if line and not line.startswith('|'):  # Skip table rows for now
                clean_text = clean_markdown_text(line)
                if clean_text:
                    elements.append(Paragraph(clean_text, normal_style))
        
        i += 1
    
    # Build PDF
    doc.build(elements)
    print(f"✅ PDF generated successfully: {str(output_file)}")

if __name__ == '__main__':
    # Get file paths
    base_dir = Path(__file__).parent.parent
    md_file = base_dir / 'docs' / 'COMPREHENSIVE_PLATFORM_DOCUMENTATION.md'
    output_file = base_dir / 'AutoDaifend_Platform_Documentation.pdf'
    
    if not md_file.exists():
        print(f"❌ Markdown file not found: {md_file}")
        sys.exit(1)
    
    print(f"📄 Reading markdown file: {md_file}")
    print(f"📝 Generating PDF: {output_file}")
    
    create_pdf_from_markdown(md_file, output_file)
    
    print(f"✅ PDF documentation generated: {output_file}")

