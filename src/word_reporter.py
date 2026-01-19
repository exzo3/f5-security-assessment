"""
Word Document Report Generator for F5 Security Assessment
Generates professional DOCX reports using python-docx
"""

from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any

try:
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.style import WD_STYLE_TYPE
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("word_reporter")


def set_cell_shading(cell, color: str):
    """Sets background color for a table cell."""
    shading = OxmlElement('w:shd')
    shading.set(qn('w:fill'), color)
    cell._tc.get_or_add_tcPr().append(shading)


def add_severity_badge(paragraph, severity: str):
    """Adds a colored severity indicator to a paragraph."""
    colors = {
        'critical': 'C53030',
        'high': 'DD6B20',
        'medium': 'D69E2E',
        'low': '38A169'
    }
    color = colors.get(severity.lower(), '718096')
    
    run = paragraph.add_run(f" [{severity.upper()}]")
    run.bold = True
    run.font.color.rgb = RGBColor.from_string(color)
    run.font.color.rgb = RGBColor.from_string(color)
    run.font.size = Pt(10)


def add_highlighted_code_block(doc, text: str):
    """Adds a code block with highlighted failed lines."""
    if not text:
        return

    # Basic clean up
    clean_text = text.replace('\r', '')
    
    # Split by lines to handle block formatting
    lines = clean_text.split('\n')
    
    for line in lines:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)  # Tight spacing for code
        
        # Check for markers
        if "[[FAIL]]" in line:
            # Parse line: "prefix [[FAIL]] content [[FAIL]] suffix"
            parts = line.split("[[FAIL]]")
            # We expect typically 3 parts: [prefix, content, suffix]
            # or if it starts/ends with marker: ['', content, '']
            
            for i, part in enumerate(parts):
                if not part: continue
                
                run = p.add_run(part)
                run.font.name = 'Consolas'
                run.font.size = Pt(9)
                
                # Odd indices are likely the highlighted content (if strictly wrapped)
                # But simple split might be tricky if multiple markers. 
                # Given our evaluator wraps the WHOLE line usually, or specific chunks.
                # Evaluator does: f"[[FAIL]]{line}[[FAIL]]" -> ['', line, '']
                # So index 1 is the content.
                if i % 2 == 1: 
                    run.font.color.rgb = RGBColor(200, 0, 0) # Red
                    run.bold = True
                else:
                    run.font.color.rgb = RGBColor(0, 0, 0)
        else:
            run = p.add_run(line)
            run.font.name = 'Consolas'
            run.font.size = Pt(9)
            run.font.color.rgb = RGBColor(0, 0, 0)


def generate_word_report(results: Dict[str, Any], output_dir: Path, timestamp: str = None) -> Path:
    """
    Generates a Word document report from the assessment results.
    
    Args:
        results: Assessment results dictionary
        output_dir: Output directory for the report
        timestamp: Report timestamp string
    
    Returns:
        Path to the generated Word document
    """
    if not DOCX_AVAILABLE:
        logger.error("python-docx not available. Install with: pip install python-docx")
        return None
    
    logger.info("Generating Word report...")
    
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    doc = Document()
    
    # Set document properties
    core_props = doc.core_properties
    core_props.author = "F5 Security Assessment Tool"
    core_props.title = "F5 BIG-IP Security Assessment Report"
    core_props.subject = "CIS Benchmark Compliance Assessment"
    
    # ==============================
    # TITLE PAGE
    # ==============================
    title = doc.add_heading('F5 BIG-IP Security Assessment Report', 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    
    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = subtitle.add_run('CIS Benchmark Compliance Analysis')
    run.font.size = Pt(14)
    run.font.color.rgb = RGBColor(100, 100, 100)
    
    doc.add_paragraph()
    
    # Report Info Table
    info_table = doc.add_table(rows=3, cols=2)
    info_table.style = 'Table Grid'
    info_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    
    info_data = [
        ('Generated:', timestamp),
        ('Security Score:', f"{results['score']}%"),
        ('Total Controls:', str(results['total_checks']))
    ]
    
    for i, (label, value) in enumerate(info_data):
        info_table.rows[i].cells[0].text = label
        info_table.rows[i].cells[1].text = value
        info_table.rows[i].cells[0].paragraphs[0].runs[0].bold = True
    
    doc.add_page_break()
    
    # ==============================
    # EXECUTIVE SUMMARY
    # ==============================
    doc.add_heading('Executive Summary', level=1)
    
    summary_para = doc.add_paragraph()
    summary_para.add_run(
        "This report presents the findings of an automated security assessment performed on "
        "F5 BIG-IP device configurations. The assessment evaluates compliance with CIS "
        "(Center for Internet Security) Benchmarks and industry best practices."
    )
    
    doc.add_paragraph()
    
    # Summary Statistics Table
    summary_table = doc.add_table(rows=5, cols=2)
    summary_table.style = 'Table Grid'
    
    stats = [
        ('Passed Controls', str(len(results['pass'])), '2F855A'),
        ('Failed Controls', str(len(results['fail'])), 'C53030'),
        ('Warnings', str(len(results.get('warning', []))), 'D69E2E'),
        ('Skipped Controls', str(len(results.get('skipped', []))), '718096'),
        ('Compliance Score', f"{results['score']}%", '2B6CB0')
    ]
    
    for i, (label, value, color) in enumerate(stats):
        summary_table.rows[i].cells[0].text = label
        summary_table.rows[i].cells[1].text = value
        set_cell_shading(summary_table.rows[i].cells[0], 'F7FAFC')
    
    doc.add_paragraph()
    
    # ==============================
    # MODULE STATUS
    # ==============================
    doc.add_heading('Module Provisioning Status', level=1)
    
    provisioned = results.get('provisioned_modules', [])
    modules = [
        ('LTM', 'Local Traffic Manager', 'ltm'),
        ('ASM', 'Application Security Manager (WAF)', 'asm'),
        ('AFM', 'Advanced Firewall Manager', 'afm'),
        ('APM', 'Access Policy Manager', 'apm'),
        ('GTM', 'Global Traffic Manager (DNS)', 'gtm')
    ]
    
    module_table = doc.add_table(rows=len(modules) + 1, cols=3)
    module_table.style = 'Table Grid'
    
    # Header row
    headers = ['Module', 'Description', 'Status']
    for i, header in enumerate(headers):
        cell = module_table.rows[0].cells[i]
        cell.text = header
        cell.paragraphs[0].runs[0].bold = True
        set_cell_shading(cell, 'E2E8F0')
    
    # Data rows
    for i, (name, desc, key) in enumerate(modules, 1):
        module_table.rows[i].cells[0].text = name
        module_table.rows[i].cells[1].text = desc
        status = "✓ Provisioned" if key in provisioned else "— Not Detected"
        module_table.rows[i].cells[2].text = status
    
    doc.add_paragraph()
    
    # ==============================
    # FILES ANALYZED
    # ==============================
    analyzed_files = results.get('analyzed_files', [])
    if analyzed_files:
        doc.add_heading('Configuration Files Analyzed', level=1)
        
        files_table = doc.add_table(rows=len(analyzed_files) + 1, cols=3)
        files_table.style = 'Table Grid'
        
        # Header
        file_headers = ['File', 'Description', 'Type']
        for i, header in enumerate(file_headers):
            cell = files_table.rows[0].cells[i]
            cell.text = header
            cell.paragraphs[0].runs[0].bold = True
            set_cell_shading(cell, 'E2E8F0')
        
        for i, file_info in enumerate(analyzed_files, 1):
            files_table.rows[i].cells[0].text = file_info['filename']
            files_table.rows[i].cells[1].text = file_info['description']
            files_table.rows[i].cells[2].text = file_info['type']
        
        doc.add_paragraph()
    
    # ==============================
    # COMPLIANCE BY CATEGORY
    # ==============================
    doc.add_heading('Compliance by Category', level=1)
    
    category_stats = results.get('category_stats', {})
    if category_stats:
        cat_table = doc.add_table(rows=len(category_stats) + 1, cols=4)
        cat_table.style = 'Table Grid'
        
        # Header
        cat_headers = ['Category', 'Passed', 'Failed', 'Compliance']
        for i, header in enumerate(cat_headers):
            cell = cat_table.rows[0].cells[i]
            cell.text = header
            cell.paragraphs[0].runs[0].bold = True
            set_cell_shading(cell, 'E2E8F0')
        
        for i, (cat_name, stats) in enumerate(category_stats.items(), 1):
            if stats['total'] > 0:
                cat_table.rows[i].cells[0].text = cat_name
                cat_table.rows[i].cells[1].text = str(stats['pass'])
                cat_table.rows[i].cells[2].text = str(stats['fail'])
                cat_table.rows[i].cells[3].text = f"{stats['percentage']}%"
    
    doc.add_page_break()
    
    # ==============================
    # FAILED CONTROLS
    # ==============================
    if results['fail']:
        doc.add_heading('Failed Controls', level=1)
        
        fail_intro = doc.add_paragraph()
        fail_intro.add_run(
            f"The following {len(results['fail'])} controls require remediation:"
        )
        
        doc.add_paragraph()
        
        for finding in results['fail']:
            # Control header
            control_para = doc.add_paragraph()
            control_para.add_run(f"{finding['id']}: {finding['title']}")
            control_para.runs[0].bold = True
            add_severity_badge(control_para, finding['severity'])
            
            # Details table
            detail_table = doc.add_table(rows=4, cols=2)
            detail_table.style = 'Table Grid'
            
            details = [
                ('Category', finding.get('category', 'N/A')),
                ('Source File', finding.get('source_file', 'bigip.conf')),
                ('Evidence', finding.get('evidence', 'N/A')[:100]),
                ('Remediation', finding.get('remediation', 'N/A'))
            ]
            
            for i, (label, value) in enumerate(details):
                detail_table.rows[i].cells[0].text = label
                detail_table.rows[i].cells[1].text = str(value)
                detail_table.rows[i].cells[0].paragraphs[0].runs[0].bold = True
                set_cell_shading(detail_table.rows[i].cells[0], 'FFF5F5')
            
            # Technical Evidence (Live Output)
            live_out = finding.get('live_output', '')
            if live_out:
                doc.add_paragraph()
                tech_header = doc.add_paragraph()
                tech_header.add_run('Technical Evidence:').bold = True
                
                # Check source
                source = finding.get('query_source', 'offline').upper()
                cmd = finding.get('live_command', '')
                if cmd:
                    src_para = doc.add_paragraph()
                    src_para.add_run(f"Source: {source} | Command: {cmd}").font.size = Pt(8)
                    src_para.paragraph_format.space_after = Pt(2)

                p = doc.add_paragraph()
                run = p.add_run(live_out)
                run.font.name = 'Consolas'
                run.font.size = Pt(9)

            # TMSH Command
            tmsh_cmd = finding.get('tmsh_command', '')
            if tmsh_cmd:
                doc.add_paragraph()
                cmd_para = doc.add_paragraph()
                cmd_para.add_run('TMSH Remediation Command:').bold = True
                
                code_para = doc.add_paragraph()
                code_run = code_para.add_run(tmsh_cmd.strip())
                code_run.font.name = 'Consolas'
                code_run.font.size = Pt(9)
            
            doc.add_paragraph()
    
    # ==============================
    # PASSED CONTROLS
    # ==============================
    if results['pass']:
        doc.add_heading('Passed Controls', level=1)
        
        pass_table = doc.add_table(rows=len(results['pass']) + 1, cols=4)
        pass_table.style = 'Table Grid'
        
        # Header
        pass_headers = ['ID', 'Title', 'Category', 'Severity']
        for i, header in enumerate(pass_headers):
            cell = pass_table.rows[0].cells[i]
            cell.text = header
            cell.paragraphs[0].runs[0].bold = True
            set_cell_shading(cell, 'C6F6D5')
        
        for i, finding in enumerate(results['pass'], 1):
            pass_table.rows[i].cells[0].text = finding['id']
            pass_table.rows[i].cells[1].text = finding['title']
            pass_table.rows[i].cells[2].text = finding.get('category', 'N/A')
            pass_table.rows[i].cells[3].text = finding['severity']
    
    # ==============================
    # SKIPPED CONTROLS
    # ==============================
    skipped = results.get('skipped', [])
    if skipped:
        doc.add_page_break()
        doc.add_heading('Skipped Controls', level=1)
        
        skip_intro = doc.add_paragraph()
        skip_intro.add_run(
            "The following controls were skipped because their required module is not "
            "provisioned or the required configuration file was not provided:"
        )
        
        skip_table = doc.add_table(rows=len(skipped) + 1, cols=4)
        skip_table.style = 'Table Grid'
        
        # Header
        skip_headers = ['ID', 'Title', 'Required Module', 'Reason']
        for i, header in enumerate(skip_headers):
            cell = skip_table.rows[0].cells[i]
            cell.text = header
            cell.paragraphs[0].runs[0].bold = True
            set_cell_shading(cell, 'E2E8F0')
        
        for i, finding in enumerate(skipped, 1):
            skip_table.rows[i].cells[0].text = finding['id']
            skip_table.rows[i].cells[1].text = finding['title']
            skip_table.rows[i].cells[2].text = finding.get('required_module', 'N/A')
            skip_table.rows[i].cells[3].text = finding.get('reason', 'N/A')
    
    # Save document
    output_file = output_dir / f"F5_Security_Assessment_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.docx"
    doc.save(str(output_file))
    
    logger.info(f"Word Report generated: {output_file}")
    return output_file
