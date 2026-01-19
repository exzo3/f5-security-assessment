"""
Professional Word Document Report Generator for F5 Security Assessment
Styled after UpGuard Cybersecurity Risk Assessment template
Features:
- Clean blue (#1D56B1) color scheme
- Professional tables with blue headers
- Severity indicators with colored circles
- Minimalist executive-focused layout
"""

from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any

try:
    from docx import Document
    from docx.shared import Inches, Pt, RGBColor, Cm, Twips
    from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.style import WD_STYLE_TYPE
    from docx.oxml.ns import qn, nsdecls
    from docx.oxml import OxmlElement, parse_xml
    DOCX_AVAILABLE = True
except ImportError:
    DOCX_AVAILABLE = False

try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("deliverables")

# ==========================================
# DESIGN CONSTANTS (UpGuard Style)
# ==========================================
PRIMARY_BLUE = "1D56B1"      # Primary blue for headers
DARK_BLUE = "0D3B7A"         # Darker blue for contrast
LIGHT_GRAY = "F5F5F5"        # Light gray for backgrounds
MEDIUM_GRAY = "E0E0E0"       # Table borders
TEXT_GRAY = "666666"         # Secondary text

# Severity colors
SEVERITY_COLORS = {
    'critical': {'bg': 'DC3545', 'text': 'FFFFFF'},
    'high': {'bg': 'FD7E14', 'text': 'FFFFFF'},
    'medium': {'bg': 'FFC107', 'text': '000000'},
    'low': {'bg': '28A745', 'text': 'FFFFFF'}
}

PRIORITY_MAP = {
    'critical': ('Inmediata', '24-48h'),
    'high': ('Alta', '7 días'),
    'medium': ('Media', '30 días'),
    'low': ('Baja', '90 días')
}


def set_cell_shading(cell, color: str):
    """Sets background color for a table cell."""
    shading = OxmlElement('w:shd')
    shading.set(qn('w:fill'), color)
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=100, bottom=100, left=120, right=120):
    """Set cell margins in twips."""
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcMar = OxmlElement('w:tcMar')
    for side, val in [('top', top), ('bottom', bottom), ('left', left), ('right', right)]:
        node = OxmlElement(f'w:{side}')
        node.set(qn('w:w'), str(val))
        node.set(qn('w:type'), 'dxa')
        tcMar.append(node)
    tcPr.append(tcMar)


def create_styled_table(doc, rows, cols, style='Table Grid'):
    """Creates a table with consistent styling."""
    table = doc.add_table(rows=rows, cols=cols)
    table.style = style
    table.autofit = True
    return table


def add_header_row(table, headers, bg_color=PRIMARY_BLUE, text_color='FFFFFF'):
    """Adds a styled header row to a table."""
    for i, header in enumerate(headers):
        cell = table.rows[0].cells[i]
        cell.text = header
        set_cell_shading(cell, bg_color)
        set_cell_margins(cell)
        for paragraph in cell.paragraphs:
            paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
            for run in paragraph.runs:
                run.bold = True
                run.font.color.rgb = RGBColor.from_string(text_color)
                run.font.size = Pt(10)
                run.font.name = 'Calibri'


def add_severity_indicator(paragraph, severity: str):
    """Adds a colored severity indicator."""
    colors = SEVERITY_COLORS.get(severity.lower(), SEVERITY_COLORS['medium'])
    labels = {'critical': 'CRÍTICO', 'high': 'ALTO', 'medium': 'MEDIO', 'low': 'BAJO'}
    
    run = paragraph.add_run(f" ● {labels.get(severity.lower(), severity.upper())}")
    run.bold = True
    run.font.color.rgb = RGBColor.from_string(colors['bg'])
    run.font.size = Pt(10)


def get_risk_level(score: float):
    """Returns risk level, color and emoji based on score."""
    if score >= 80:
        return "BAJO", "28A745", "🟢"
    elif score >= 50:
        return "MEDIO", "FFC107", "🟡"
    else:
        return "ALTO", "DC3545", "🔴"


def get_impact_description(finding: Dict) -> str:
    """Generates operational impact description."""
    impacts = {
        'Management Access': {
            'critical': 'Riesgo de acceso no autorizado al plano de gestión.',
            'high': 'Exposición de interfaces de administración.',
            'medium': 'Configuración subóptima de acceso.',
            'low': 'Mejora recomendada en políticas de acceso.'
        },
        'Network Security': {
            'critical': 'Exposición crítica de servicios de red.',
            'high': 'Configuración de red insegura.',
            'medium': 'Segmentación de red mejorable.',
            'low': 'Optimización de configuración de red.'
        },
        'SSL/TLS Configuration': {
            'critical': 'Protocolos SSL/TLS obsoletos en uso.',
            'high': 'Cifrados débiles habilitados.',
            'medium': 'Configuración TLS subóptima.',
            'low': 'Mejoras menores en configuración criptográfica.'
        },
        'OS Hardening': {
            'critical': 'Sistema operativo base vulnerable.',
            'high': 'Hardening OS insuficiente.',
            'medium': 'Configuración OS mejorable.',
            'low': 'Mejoras menores de hardening.'
        }
    }
    
    category = finding.get('category', 'System Settings')
    severity = finding.get('severity', 'medium').lower()
    
    if category in impacts and severity in impacts[category]:
        return impacts[category][severity]
    return "Revisar remediación propuesta."


def add_section_header(doc, title: str, level: int = 1):
    """Adds a styled section header."""
    heading = doc.add_heading(title, level=level)
    for run in heading.runs:
        run.font.color.rgb = RGBColor.from_string(DARK_BLUE)
        run.font.name = 'Calibri'


def add_info_box(doc, label: str, value: str):
    """Adds an info box with label and value."""
    table = doc.add_table(rows=1, cols=1)
    cell = table.rows[0].cells[0]
    set_cell_shading(cell, LIGHT_GRAY)
    set_cell_margins(cell, 80, 80, 100, 100)
    
    para = cell.paragraphs[0]
    label_run = para.add_run(f"{label}: ")
    label_run.bold = True
    label_run.font.size = Pt(9)
    label_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    value_run = para.add_run(value)
    value_run.font.size = Pt(11)
    value_run.font.name = 'Calibri'


def add_highlighted_code_paragraph(doc, text: str):
    """Adds a paragraph with highlighted code lines (for table cells and blocks)."""
    if not text:
        return

    # Basic clean up
    clean_text = text.replace('\r', '')
    lines = clean_text.split('\n')
    
    for line in lines:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1
        
        if "[[FAIL]]" in line:
            parts = line.split("[[FAIL]]")
            for i, part in enumerate(parts):
                if not part: continue
                run = p.add_run(part)
                run.font.name = 'Consolas'
                run.font.size = Pt(8)
                if i % 2 == 1: # Highlight
                    run.font.color.rgb = RGBColor.from_string('DC3545') # Red
                    run.bold = True
                else:
                    run.font.color.rgb = RGBColor.from_string('000000')
        else:
            run = p.add_run(line)
            run.font.name = 'Consolas'
            run.font.size = Pt(8)
            run.font.color.rgb = RGBColor.from_string('000000')


# =============================================================================
# DOCUMENT 1: INFORME EJECUTIVO DE RIESGO
# =============================================================================
def generate_executive_report(results: Dict[str, Any], output_dir: Path, timestamp: str) -> Path:
    """
    Generates Executive Risk Report with UpGuard-style design.
    """
    if not DOCX_AVAILABLE:
        logger.error("python-docx not available")
        return None
    
    logger.info("Generating Executive Risk Report (UpGuard style)...")
    doc = Document()
    
    # Document properties
    doc.core_properties.title = "Informe Ejecutivo de Riesgo"
    doc.core_properties.author = "Security Assessment"
    
    # ===== COVER PAGE =====
    # Add spacing
    for _ in range(3):
        doc.add_paragraph()
    
    # Main title
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title.add_run("INFORME EJECUTIVO\nDE RIESGO")
    title_run.bold = True
    title_run.font.size = Pt(36)
    title_run.font.color.rgb = RGBColor.from_string(PRIMARY_BLUE)
    title_run.font.name = 'Calibri'
    
    doc.add_paragraph()
    
    # Subtitle
    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_run = subtitle.add_run("Evaluación de Seguridad F5 BIG-IP")
    sub_run.font.size = Pt(18)
    sub_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    sub_run.font.name = 'Calibri'
    
    doc.add_paragraph()
    doc.add_paragraph()
    
    # Risk Level Box
    score = results['score']
    risk_level, risk_color, risk_emoji = get_risk_level(score)
    
    risk_table = doc.add_table(rows=1, cols=1)
    risk_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    risk_cell = risk_table.rows[0].cells[0]
    set_cell_shading(risk_cell, risk_color)
    set_cell_margins(risk_cell, 200, 200, 400, 400)
    
    risk_para = risk_cell.paragraphs[0]
    risk_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    risk_run = risk_para.add_run(f"NIVEL DE RIESGO: {risk_level}")
    risk_run.bold = True
    risk_run.font.size = Pt(24)
    risk_run.font.color.rgb = RGBColor.from_string('FFFFFF')
    risk_run.font.name = 'Calibri'
    
    doc.add_paragraph()
    
    # Score
    score_para = doc.add_paragraph()
    score_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    score_run = score_para.add_run(f"{score}%")
    score_run.bold = True
    score_run.font.size = Pt(48)
    score_run.font.color.rgb = RGBColor.from_string(PRIMARY_BLUE)
    
    score_label = doc.add_paragraph()
    score_label.alignment = WD_ALIGN_PARAGRAPH.CENTER
    label_run = score_label.add_run("Score de Cumplimiento")
    label_run.font.size = Pt(12)
    label_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    # Date
    for _ in range(4):
        doc.add_paragraph()
    
    date_para = doc.add_paragraph()
    date_para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date_run = date_para.add_run(f"Generado: {timestamp}")
    date_run.font.size = Pt(10)
    date_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    doc.add_page_break()
    
    # ===== EXECUTIVE SUMMARY =====
    add_section_header(doc, "Resumen Ejecutivo")
    
    # Summary table
    critical_count = len([f for f in results['fail'] if f.get('severity', '').lower() == 'critical'])
    high_count = len([f for f in results['fail'] if f.get('severity', '').lower() == 'high'])
    
    summary_table = create_styled_table(doc, 7, 2)
    add_header_row(summary_table, ['Métrica', 'Valor'])
    
    summary_data = [
        ('Controles Evaluados', str(results['total_checks'])),
        ('Controles Aprobados', str(len(results['pass']))),
        ('Controles Fallidos', str(len(results['fail']))),
        ('Hallazgos Críticos', str(critical_count)),
        ('Hallazgos de Alto Riesgo', str(high_count)),
        ('Archivos Analizados', str(len(results.get('analyzed_files', []))))
    ]
    
    for i, (label, value) in enumerate(summary_data, 1):
        summary_table.rows[i].cells[0].text = label
        summary_table.rows[i].cells[1].text = value
        if i % 2 == 0:
            set_cell_shading(summary_table.rows[i].cells[0], LIGHT_GRAY)
            set_cell_shading(summary_table.rows[i].cells[1], LIGHT_GRAY)
    
    doc.add_paragraph()
    
    # ===== RISK BY SEVERITY =====
    add_section_header(doc, "Riesgos por Severidad")
    
    severity_table = create_styled_table(doc, 5, 3)
    add_header_row(severity_table, ['Severidad', 'Cantidad', 'Tiempo de Remediación'])
    
    severity_data = [
        ('CRÍTICO', critical_count, '24-48 horas', 'DC3545'),
        ('ALTO', high_count, '7 días', 'FD7E14'),
        ('MEDIO', len([f for f in results['fail'] if f.get('severity', '').lower() == 'medium']), '30 días', 'FFC107'),
        ('BAJO', len([f for f in results['fail'] if f.get('severity', '').lower() == 'low']), '90 días', '28A745')
    ]
    
    for i, (sev, count, time, color) in enumerate(severity_data, 1):
        cell0 = severity_table.rows[i].cells[0]
        cell0.text = f"● {sev}"
        cell0.paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string(color)
        cell0.paragraphs[0].runs[0].bold = True
        severity_table.rows[i].cells[1].text = str(count)
        severity_table.rows[i].cells[2].text = time
    
    doc.add_paragraph()
    
    # ===== RISK BY CATEGORY =====
    add_section_header(doc, "Cumplimiento por Categoría")
    
    category_stats = results.get('category_stats', {})
    active_categories = [(k, v) for k, v in category_stats.items() if v['total'] > 0]
    
    if active_categories:
        cat_table = create_styled_table(doc, len(active_categories) + 1, 4)
        add_header_row(cat_table, ['Categoría', 'Cumplimiento', 'Estado', 'Prioridad'])
        
        for i, (cat_name, stats) in enumerate(active_categories, 1):
            pct = stats['percentage']
            level, color, _ = get_risk_level(pct)
            
            cat_table.rows[i].cells[0].text = cat_name
            cat_table.rows[i].cells[1].text = f"{pct}%"
            
            status_cell = cat_table.rows[i].cells[2]
            status_cell.text = f"● {level}"
            status_cell.paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string(color)
            status_cell.paragraphs[0].runs[0].bold = True
            
            priority = "URGENTE" if pct < 50 else ("MEDIA" if pct < 80 else "BAJA")
            cat_table.rows[i].cells[3].text = priority
            
            if i % 2 == 0:
                for cell in cat_table.rows[i].cells:
                    set_cell_shading(cell, LIGHT_GRAY)
    
    doc.add_paragraph()
    
    # ===== RECOMMENDATIONS =====
    add_section_header(doc, "Recomendaciones")
    
    if critical_count > 0:
        rec = doc.add_paragraph()
        rec.add_run("● ").font.color.rgb = RGBColor.from_string('DC3545')
        rec.add_run(f"CRÍTICO: {critical_count} hallazgo(s) requieren atención inmediata (24-48h)")
    
    if high_count > 0:
        rec = doc.add_paragraph()
        rec.add_run("● ").font.color.rgb = RGBColor.from_string('FD7E14')
        rec.add_run(f"ALTO: {high_count} hallazgo(s) deben remediarse en 7 días")
    
    if score < 50:
        doc.add_paragraph("● Se recomienda un plan de remediación integral.")
    elif score < 80:
        doc.add_paragraph("● Priorizar remediación de hallazgos críticos y altos.")
    else:
        doc.add_paragraph("● Mantener monitoreo continuo y aplicar mejoras menores.")
    
    # Save
    output_file = output_dir / f"01_Informe_Ejecutivo_{datetime.now().strftime('%Y%m%d')}.docx"
    doc.save(str(output_file))
    logger.info(f"Executive Report saved: {output_file}")
    return output_file


# =============================================================================
# DOCUMENT 2: MATRIZ DE HALLAZGOS TÉCNICOS
# =============================================================================
def generate_technical_matrix(results: Dict[str, Any], output_dir: Path, timestamp: str) -> Path:
    """
    Generates Technical Findings Matrix with UpGuard-style design.
    """
    if not DOCX_AVAILABLE:
        logger.error("python-docx not available")
        return None
    
    logger.info("Generating Technical Findings Matrix (UpGuard style)...")
    doc = Document()
    
    doc.core_properties.title = "Matriz de Hallazgos Técnicos"
    
    # ===== TITLE =====
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title.add_run("MATRIZ DE HALLAZGOS TÉCNICOS")
    title_run.bold = True
    title_run.font.size = Pt(24)
    title_run.font.color.rgb = RGBColor.from_string(PRIMARY_BLUE)
    
    date = doc.add_paragraph()
    date.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date.add_run(timestamp).font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    doc.add_paragraph()
    
    # ===== SUMMARY BY SEVERITY =====
    add_section_header(doc, "Resumen por Severidad")
    
    severity_counts = {
        'critical': len([f for f in results['fail'] if f.get('severity', '').lower() == 'critical']),
        'high': len([f for f in results['fail'] if f.get('severity', '').lower() == 'high']),
        'medium': len([f for f in results['fail'] if f.get('severity', '').lower() == 'medium']),
        'low': len([f for f in results['fail'] if f.get('severity', '').lower() == 'low'])
    }
    
    summary_table = create_styled_table(doc, 5, 4)
    add_header_row(summary_table, ['Severidad', 'Cantidad', 'Prioridad', 'SLA'])
    
    severity_info = [
        ('CRÍTICO', severity_counts['critical'], 'Inmediata', '24-48h', 'DC3545'),
        ('ALTO', severity_counts['high'], 'Alta', '7 días', 'FD7E14'),
        ('MEDIO', severity_counts['medium'], 'Media', '30 días', 'FFC107'),
        ('BAJO', severity_counts['low'], 'Baja', '90 días', '28A745')
    ]
    
    for i, (sev, count, priority, sla, color) in enumerate(severity_info, 1):
        cell0 = summary_table.rows[i].cells[0]
        cell0.text = f"● {sev}"
        cell0.paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string(color)
        cell0.paragraphs[0].runs[0].bold = True
        summary_table.rows[i].cells[1].text = str(count)
        summary_table.rows[i].cells[2].text = priority
        summary_table.rows[i].cells[3].text = sla
    
    doc.add_paragraph()
    
    # ===== DETAILED FINDINGS =====
    add_section_header(doc, "Detalle de Hallazgos")
    
    findings_by_severity = {
        'critical': [f for f in results['fail'] if f.get('severity', '').lower() == 'critical'],
        'high': [f for f in results['fail'] if f.get('severity', '').lower() == 'high'],
        'medium': [f for f in results['fail'] if f.get('severity', '').lower() == 'medium'],
        'low': [f for f in results['fail'] if f.get('severity', '').lower() == 'low']
    }
    
    finding_num = 1
    for severity, findings in findings_by_severity.items():
        if not findings:
            continue
        
        color = SEVERITY_COLORS[severity]['bg']
        severity_label = {'critical': 'Críticos', 'high': 'Alto Riesgo', 
                         'medium': 'Riesgo Medio', 'low': 'Bajo Riesgo'}
        
        # Section header
        sev_header = doc.add_paragraph()
        sev_run = sev_header.add_run(f"● Hallazgos {severity_label[severity]} ({len(findings)})")
        sev_run.bold = True
        sev_run.font.color.rgb = RGBColor.from_string(color)
        sev_run.font.size = Pt(14)
        
        for finding in findings:
            # Finding table (7 rows for ID, Title, Category, Impact, Remediation, Risk Ev, Tech Ev)
            finding_table = create_styled_table(doc, 7, 2)
            
            # Row 1: ID and Title
            finding_table.rows[0].cells[0].text = "ID"
            finding_table.rows[0].cells[1].text = finding['id']
            set_cell_shading(finding_table.rows[0].cells[0], PRIMARY_BLUE)
            finding_table.rows[0].cells[0].paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string('FFFFFF')
            finding_table.rows[0].cells[0].paragraphs[0].runs[0].bold = True
            
            # Row 2: Title
            finding_table.rows[1].cells[0].text = "Hallazgo"
            finding_table.rows[1].cells[1].text = finding['title']
            set_cell_shading(finding_table.rows[1].cells[0], LIGHT_GRAY)
            
            # Row 3: Category
            finding_table.rows[2].cells[0].text = "Categoría"
            finding_table.rows[2].cells[1].text = finding.get('category', 'N/A')
            set_cell_shading(finding_table.rows[2].cells[0], LIGHT_GRAY)
            
            # Row 4: Impact
            finding_table.rows[3].cells[0].text = "Impacto"
            finding_table.rows[3].cells[1].text = get_impact_description(finding)
            set_cell_shading(finding_table.rows[3].cells[0], LIGHT_GRAY)
            
            # Row 5: Remediation
            finding_table.rows[4].cells[0].text = "Remediación"
            finding_table.rows[4].cells[1].text = finding.get('remediation', 'N/A')
            set_cell_shading(finding_table.rows[4].cells[0], LIGHT_GRAY)
            
            finding_table.rows[5].cells[0].text = "Evidencia de Riesgo"
            evidence_text = finding.get('evidence', 'No disponible')
            # Truncate for Word readability
            if len(evidence_text) > 300:
                evidence_text = evidence_text[:300] + "..."
            finding_table.rows[5].cells[1].text = evidence_text
            set_cell_shading(finding_table.rows[5].cells[0], LIGHT_GRAY)
            # Style evidence cell with monospace-like appearance
            for paragraph in finding_table.rows[5].cells[1].paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(9)
                    run.font.name = 'Consolas'
            
            # Row 7: Technical Evidence (Live Output)
            if finding.get('live_output'):
                finding_table.rows[6].cells[0].text = "Evidencia Técnica"
                set_cell_shading(finding_table.rows[6].cells[0], LIGHT_GRAY)
                finding_table.rows[6].cells[1].text = finding.get('live_output')
                
                # Style monospace
                for paragraph in finding_table.rows[6].cells[1].paragraphs:
                    for run in paragraph.runs:
                        run.font.size = Pt(9)
                        run.font.name = 'Consolas'
            else:
                # If no technical evidence, merge or hide? Just leave empty or N/A
                finding_table.rows[6].cells[0].text = "Evidencia Técnica"
                finding_table.rows[6].cells[1].text = "N/A"
                set_cell_shading(finding_table.rows[6].cells[0], LIGHT_GRAY)
            
            doc.add_paragraph()
            finding_num += 1
    
    # ===== MANUAL CONTROLS SECTION =====
    manual_controls = [f for f in results.get('pass', []) if f.get('is_manual', False)]
    if manual_controls:
        doc.add_page_break()
        add_section_header(doc, "Controles Manuales Verificados")
        
        info_para = doc.add_paragraph()
        info_run = info_para.add_run("Los siguientes controles requieren verificación manual via GUI. "
                                      "Complete la sección de evidencia con capturas de pantalla.")
        info_run.font.size = Pt(10)
        info_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
        info_run.italic = True
        
        doc.add_paragraph()
        
        for finding in manual_controls:
            # Manual control table (5 rows: ID, Title, Category, Verification Steps, Evidence Placeholder)
            manual_table = create_styled_table(doc, 5, 2)
            
            # Row 1: ID
            manual_table.rows[0].cells[0].text = "ID"
            manual_table.rows[0].cells[1].text = finding['id']
            set_cell_shading(manual_table.rows[0].cells[0], '28A745')  # Green for manual pass
            manual_table.rows[0].cells[0].paragraphs[0].runs[0].font.color.rgb = RGBColor.from_string('FFFFFF')
            manual_table.rows[0].cells[0].paragraphs[0].runs[0].bold = True
            
            # Row 2: Title
            manual_table.rows[1].cells[0].text = "Control"
            manual_table.rows[1].cells[1].text = finding['title']
            set_cell_shading(manual_table.rows[1].cells[0], LIGHT_GRAY)
            
            # Row 3: Category
            manual_table.rows[2].cells[0].text = "Categoría"
            manual_table.rows[2].cells[1].text = finding.get('category', 'N/A')
            set_cell_shading(manual_table.rows[2].cells[0], LIGHT_GRAY)
            
            # Row 4: Verification Steps
            manual_table.rows[3].cells[0].text = "Verificación"
            manual_table.rows[3].cells[1].text = finding.get('remediation', 'Ver GUI')
            set_cell_shading(manual_table.rows[3].cells[0], LIGHT_GRAY)
            
            # Row 5: Evidence Placeholder (empty box for user to add screenshot)
            manual_table.rows[4].cells[0].text = "Evidencia"
            evidence_cell = manual_table.rows[4].cells[1]
            evidence_cell.text = "[Agregar captura de pantalla aquí]"
            set_cell_shading(manual_table.rows[4].cells[0], LIGHT_GRAY)
            set_cell_shading(evidence_cell, 'FFFDE7')  # Light yellow background
            for paragraph in evidence_cell.paragraphs:
                for run in paragraph.runs:
                    run.font.color.rgb = RGBColor.from_string('856404')
                    run.italic = True
            
            # Set minimum height for evidence cell (for screenshot space)
            tc = evidence_cell._tc
            tcPr = tc.get_or_add_tcPr()
            tcH = OxmlElement('w:tcH')
            tcH.set(qn('w:val'), '1440')  # Approx 1 inch height
            tcH.set(qn('w:hRule'), 'atLeast')
            tcPr.append(tcH)
            
            doc.add_paragraph()
    
    # Save
    output_file = output_dir / f"02_Matriz_Hallazgos_{datetime.now().strftime('%Y%m%d')}.docx"
    doc.save(str(output_file))
    logger.info(f"Technical Matrix saved: {output_file}")
    return output_file


# =============================================================================
# DOCUMENT 3: PLAN DE REMEDIACIÓN (PLAYBOOK)
# =============================================================================
def generate_remediation_playbook(results: Dict[str, Any], output_dir: Path, timestamp: str) -> Path:
    """
    Generates Remediation Playbook with UpGuard-style design.
    """
    if not DOCX_AVAILABLE:
        logger.error("python-docx not available")
        return None
    
    logger.info("Generating Remediation Playbook (UpGuard style)...")
    doc = Document()
    
    doc.core_properties.title = "Plan de Remediación"
    
    # ===== TITLE =====
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title.add_run("PLAN DE REMEDIACIÓN")
    title_run.bold = True
    title_run.font.size = Pt(24)
    title_run.font.color.rgb = RGBColor.from_string(PRIMARY_BLUE)
    
    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_run = subtitle.add_run("Comandos TMSH para Corrección de Vulnerabilidades")
    sub_run.font.size = Pt(14)
    sub_run.font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    date = doc.add_paragraph()
    date.alignment = WD_ALIGN_PARAGRAPH.CENTER
    date.add_run(timestamp).font.color.rgb = RGBColor.from_string(TEXT_GRAY)
    
    doc.add_paragraph()
    
    # ===== WARNING BOX =====
    warning_table = doc.add_table(rows=1, cols=1)
    warning_cell = warning_table.rows[0].cells[0]
    set_cell_shading(warning_cell, 'FFF3CD')
    set_cell_margins(warning_cell, 150, 150, 200, 200)
    
    warning_para = warning_cell.paragraphs[0]
    warn_run = warning_para.add_run("⚠ IMPORTANTE: ")
    warn_run.bold = True
    warn_run.font.color.rgb = RGBColor.from_string('856404')
    warning_para.add_run("Ejecutar en ambiente de prueba antes de producción. Realizar backup previo.")
    
    doc.add_paragraph()
    
    # ===== BACKUP COMMANDS =====
    add_section_header(doc, "Paso 1: Backup de Configuración")
    
    backup_box = doc.add_table(rows=1, cols=1)
    backup_cell = backup_box.rows[0].cells[0]
    set_cell_shading(backup_cell, 'E8E8E8')
    set_cell_margins(backup_cell, 100, 100, 150, 150)
    
    backup_para = backup_cell.paragraphs[0]
    backup_code = backup_para.add_run(
        "tmsh save sys config\n"
        "tmsh save sys ucs /var/local/ucs/backup_$(date +%Y%m%d).ucs"
    )
    backup_code.font.name = 'Consolas'
    backup_code.font.size = Pt(10)
    
    doc.add_paragraph()
    
    # ===== REMEDIATION BY PRIORITY =====
    add_section_header(doc, "Paso 2: Comandos de Remediación")
    
    priority_order = ['critical', 'high', 'medium', 'low']
    priority_labels = {
        'critical': 'PRIORIDAD 1 - CRÍTICO (24-48h)',
        'high': 'PRIORIDAD 2 - ALTO (7 días)',
        'medium': 'PRIORIDAD 3 - MEDIO (30 días)',
        'low': 'PRIORIDAD 4 - BAJO (90 días)'
    }
    
    for severity in priority_order:
        findings = [f for f in results['fail'] if f.get('severity', '').lower() == severity]
        if not findings:
            continue
        
        color = SEVERITY_COLORS[severity]['bg']
        
        # Priority header
        priority_para = doc.add_paragraph()
        priority_run = priority_para.add_run(f"● {priority_labels[severity]}")
        priority_run.bold = True
        priority_run.font.color.rgb = RGBColor.from_string(color)
        priority_run.font.size = Pt(12)
        
        for finding in findings:
            tmsh_cmd = finding.get('tmsh_command', '')
            if not tmsh_cmd:
                continue
            
            # Finding header
            finding_para = doc.add_paragraph()
            finding_para.add_run(f"{finding['id']}: ").bold = True
            finding_para.add_run(finding['title'])
            
            # Command box
            cmd_table = doc.add_table(rows=1, cols=1)
            cmd_cell = cmd_table.rows[0].cells[0]
            set_cell_shading(cmd_cell, 'F8F8F8')
            set_cell_margins(cmd_cell, 80, 80, 120, 120)
            
            cmd_para = cmd_cell.paragraphs[0]
            cmd_run = cmd_para.add_run(tmsh_cmd.strip())
            cmd_run.font.name = 'Consolas'
            cmd_run.font.size = Pt(9)
            
            doc.add_paragraph()
    
    doc.add_page_break()
    
    # ===== POST-EXECUTION =====
    add_section_header(doc, "Paso 3: Verificación Post-Remediación")
    
    post_box = doc.add_table(rows=1, cols=1)
    post_cell = post_box.rows[0].cells[0]
    set_cell_shading(post_cell, 'E8E8E8')
    set_cell_margins(post_cell, 100, 100, 150, 150)
    
    post_para = post_cell.paragraphs[0]
    post_code = post_para.add_run(
        "# Guardar configuración\n"
        "tmsh save sys config\n\n"
        "# Verificar estado\n"
        "tmsh show sys failover\n"
        "tmsh show sys provision\n\n"
        "# Sincronizar HA (si aplica)\n"
        "tmsh run cm config-sync to-group <device-group>"
    )
    post_code.font.name = 'Consolas'
    post_code.font.size = Pt(10)
    
    doc.add_paragraph()
    
    # ===== CHECKLIST =====
    add_section_header(doc, "Checklist de Verificación")
    
    checklist_items = [
        "Verificar servicios operativos",
        "Confirmar sincronización HA",
        "Validar acceso a gestión",
        "Revisar logs por errores",
        "Re-ejecutar assessment"
    ]
    
    for item in checklist_items:
        check_para = doc.add_paragraph()
        check_para.add_run("☐ ").font.size = Pt(14)
        check_para.add_run(item)
    
    # Save
    output_file = output_dir / f"03_Plan_Remediacion_{datetime.now().strftime('%Y%m%d')}.docx"
    doc.save(str(output_file))
    logger.info(f"Remediation Playbook saved: {output_file}")
    return output_file


# =============================================================================
# MAIN FUNCTION
# =============================================================================
def generate_all_deliverables(results: Dict[str, Any], output_dir: Path, timestamp: str = None) -> List[Path]:
    """Generates all 3 deliverable documents with UpGuard-style design."""
    if not DOCX_AVAILABLE:
        logger.error("python-docx not available. Install with: pip install python-docx")
        return []
    
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    generated_files = []
    
    exec_report = generate_executive_report(results, output_dir, timestamp)
    if exec_report:
        generated_files.append(exec_report)
    
    tech_matrix = generate_technical_matrix(results, output_dir, timestamp)
    if tech_matrix:
        generated_files.append(tech_matrix)
    
    playbook = generate_remediation_playbook(results, output_dir, timestamp)
    if playbook:
        generated_files.append(playbook)
    
    logger.info(f"Generated {len(generated_files)} deliverable documents")
    return generated_files
