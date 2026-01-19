from pathlib import Path
from datetime import datetime
from jinja2 import Environment, FileSystemLoader

try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("reporter")

try:
    from weasyprint import HTML, CSS
    WEASYPRINT_AVAILABLE = True
except (ImportError, OSError) as e:
    logger.warning(f"WeasyPrint not available: {e}")
    WEASYPRINT_AVAILABLE = False


def generate_pdf_report(results: dict, output_dir: Path, template_dir: Path, timestamp: str = None):
    """
    Generates a PDF/HTML report from the assessment results.
    """
    logger.info("Generating report...")
    
    if timestamp is None:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    env = Environment(loader=FileSystemLoader(str(template_dir)))
    template = env.get_template("report.html")
    
    # Prepare data
    category_stats = results.get('category_stats', {})
    provisioned_modules = results.get('provisioned_modules', [])
    skipped = results.get('skipped', [])
    analyzed_files = results.get('analyzed_files', [])
    
    html_out = template.render(
        score=results['score'],
        passes=results['pass'],
        fails=results['fail'],
        warnings=results.get('warning', []),
        skipped=skipped,
        total=results['total_checks'],
        timestamp=timestamp,
        category_stats=category_stats,
        provisioned_modules=provisioned_modules,
        analyzed_files=analyzed_files,
        modules=results.get('modules', {}),
        use_api=results.get('use_api', False)
    )
    
    
    # Always save HTML report first
    html_file = output_dir / "F5_Security_Assessment_Report.html"
    with open(html_file, 'w', encoding='utf-8') as f:
        f.write(html_out)
    logger.info(f"HTML Report generated: {html_file}")

    if WEASYPRINT_AVAILABLE:
        try:
            output_file = output_dir / "F5_Security_Assessment_Report.pdf"
            HTML(string=html_out, base_url=str(template_dir)).write_pdf(target=str(output_file))
            logger.info(f"PDF Report generated: {output_file}")
            return output_file
        except (OSError, ImportError) as e:
            # Common error on Windows: missing GTK libraries
            if "libgobject" in str(e) or "library" in str(e):
                 logger.warning("PDF generation skipped: Missing GTK runtime libraries.")
                 logger.warning("Open the HTML report in a browser and use 'Print to PDF' instead.")
            else:
                 logger.error(f"Failed to generate PDF: {e}")
            return html_file
        except Exception as e:
            logger.error(f"Failed to generate PDF: {e}")
            logger.info("Using HTML report as fallback.")
            return html_file
    
    return html_file
