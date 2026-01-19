import argparse
import sys
from pathlib import Path
from datetime import datetime
import yaml

# Handle both local and Docker execution
try:
    from .parser import parse_all_configs, parse_bigip_conf
    from .evaluator import evaluate_rules
    from .reporter import generate_pdf_report
    from .word_reporter import generate_word_report, DOCX_AVAILABLE
    from .deliverables import generate_all_deliverables
    from .utils import setup_logger
except ImportError:
    from parser import parse_all_configs, parse_bigip_conf
    from evaluator import evaluate_rules
    from reporter import generate_pdf_report
    from word_reporter import generate_word_report, DOCX_AVAILABLE
    from deliverables import generate_all_deliverables
    from utils import setup_logger

logger = setup_logger("main")


def load_rules(rules_path: Path):
    """Loads assessment rules from YAML file."""
    if not rules_path.exists():
        logger.error(f"Rules file not found: {rules_path}")
        sys.exit(1)
    with open(rules_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f).get('rules', [])


def main():
    parser = argparse.ArgumentParser(
        description="F5 BIG-IP Security Assessment Tool - CIS Benchmark Compliance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Default: REST API mode (requires --mgmt-ip)
  python main.py --mgmt-ip 10.120.250.29 --output ./output --rules ./rules.yaml
  
  # SSH/TMSH mode (alternative)
  python main.py --ssh --mgmt-ip 10.120.250.29 --output ./output
  
  # Offline mode (analyze .conf files only)
  python main.py --offline --input ./input --output ./output

Connection Modes:
  (default)   - REST API (iControl REST) - recommended
  --ssh       - SSH/TMSH connection - alternative
  --offline   - Analyze .conf files only - no live connection

Output Formats:
  html         - HTML report (can be printed to PDF via browser)
  word         - Single Microsoft Word DOCX document  
  deliverables - 3 separate documents:
                   • 01_Informe_Ejecutivo - Executive Risk Report (traffic light)
                   • 02_Matriz_Hallazgos - Technical Findings Matrix
                   • 03_Plan_Remediacion - Remediation Playbook
  all          - Generate HTML + all Word deliverables (default)
        """
    )
    parser.add_argument("--mgmt-ip", type=str, required=False,
                        help="F5 management IP address (required for API/SSH modes)")
    parser.add_argument("--input", "-i", type=Path, default=Path("./input"),
                        help="Input directory containing config files (for offline mode or fallback)")
    parser.add_argument("--output", "-o", type=Path, default=Path("./output"),
                        help="Output directory for reports")
    parser.add_argument("--rules", "-r", type=Path, default=Path("./rules.yaml"),
                        help="Path to rules.yaml")
    parser.add_argument("--format", "-f", type=str, default="all",
                        choices=["html", "word", "deliverables", "all"],
                        help="Output format (default: all)")
    parser.add_argument("--ssh", action="store_true",
                        help="Use SSH/TMSH connection instead of REST API")
    parser.add_argument("--offline", action="store_true",
                        help="Offline mode: analyze .conf files only, no live connection")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose output")
    
    args = parser.parse_args()
    
    # Validate input directory
    if not args.input.exists():
        logger.error(f"Input directory does not exist: {args.input}")
        if args.input == Path("/app/input"):
            logger.warning("Using default /app/input. Provide --input for local usage.")
        sys.exit(1)
    
    # Create output directory
    args.output.mkdir(mode=0o777, parents=True, exist_ok=True)
    
    # Load Rules
    logger.info(f"Loading rules from {args.rules}...")
    rules = load_rules(args.rules)
    logger.info(f"Loaded {len(rules)} rules.")
    
    # Parse Configuration Files (for offline mode or fallback)
    logger.info(f"Parsing configurations from: {args.input}")
    configs = parse_all_configs(args.input)
    
    if not configs:
        logger.error("No configuration files found!")
        sys.exit(1)
    
    logger.info(f"Parsed {len(configs)} configuration files")
    
    # Determine mode of operation - HYBRID IS NOW DEFAULT if both inputs exist
    # 1. Always try to parse configs unless explicitly ignored (not implemented yet, assuming we always want config if available)
    
    # Initialize connectors
    f5_connector = None
    f5_api_client = None
    target_ip = args.mgmt_ip
    
    # Handle connection mode
    use_api = not args.offline and not args.ssh and target_ip
    use_ssh = args.ssh and target_ip
    
    # API Mode (REST) - Default when mgmt-ip is provided
    if use_api:
        try:
            from f5_api_client import F5APIClient, REQUESTS_AVAILABLE
        except ImportError:
            from .f5_api_client import F5APIClient, REQUESTS_AVAILABLE
        
        if not REQUESTS_AVAILABLE:
            logger.error("requests library not installed. Install with: pip install requests")
            logger.info("Falling back to offline mode...")
        else:
            username, password = F5APIClient.get_credentials()
            f5_api_client = F5APIClient()
            if f5_api_client.connect(target_ip, username, password):
                logger.info("✓ REST API mode enabled (Hybrid)")
            else:
                logger.error("Failed to establish REST API connection. Falling back to offline mode.")
                f5_api_client = None
    
    # SSH Mode - Alternative when --ssh flag is used
    elif use_ssh:
        try:
            from f5_connector import F5Connector, PARAMIKO_AVAILABLE
        except ImportError:
            from .f5_connector import F5Connector, PARAMIKO_AVAILABLE
        
        if not PARAMIKO_AVAILABLE:
            logger.error("Paramiko not installed. Install with: pip install paramiko")
            logger.info("Falling back to offline mode...")
        else:
            username, password = F5Connector.get_credentials()
            f5_connector = F5Connector()
            if f5_connector.connect(target_ip, username, password):
                logger.info("✓ SSH/TMSH mode enabled (Hybrid)")
            else:
                logger.error("Failed to establish SSH connection. Falling back to offline mode.")
                f5_connector = None
    
    # Explicit Offline Mode logging
    if args.offline:
         logger.info("Running in OFFLINE mode as requested (No live connection).")
    elif not target_ip:
         logger.info("No --mgmt-ip provided. Running in OFFLINE mode.")
    
    # Evaluate Rules
    logger.info("Evaluating rules against configurations...")
    try:
        results = evaluate_rules(configs, rules, f5_connector=f5_connector, f5_api_client=f5_api_client)
    finally:
        # Ensure disconnection
        if f5_connector:
            f5_connector.disconnect()
        if f5_api_client:
            f5_api_client.disconnect()
    
    # Log Summary
    logger.info("=" * 60)
    logger.info(f"Assessment Complete!")
    logger.info(f"  Security Score: {results['score']}%")
    logger.info(f"  Passed: {len(results['pass'])}")
    logger.info(f"  Failed: {len(results['fail'])}")
    logger.info(f"  Warnings: {len(results['warning'])}")
    logger.info(f"  Skipped: {len(results['skipped'])}")
    logger.info(f"  Files Analyzed: {len(results['analyzed_files'])}")
    logger.info("=" * 60)
    
    # Generate timestamp
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Determine template directory
    base_dir = Path(__file__).resolve().parent.parent
    template_dir = base_dir / "templates"
    
    if not template_dir.exists():
        template_dir = Path("/app/templates")
    
    if not template_dir.exists():
        logger.error(f"Templates directory not found: {template_dir}")
        sys.exit(1)
    
    # Generate Reports based on format
    reports_generated = []
    
    # HTML Report
    if args.format in ["html", "all"]:
        logger.info("Generating HTML report...")
        html_path = generate_pdf_report(results, args.output, template_dir, timestamp)
        reports_generated.append(f"HTML: {html_path}")
    
    # Single Word Document
    if args.format == "word":
        if DOCX_AVAILABLE:
            logger.info("Generating Word report...")
            word_path = generate_word_report(results, args.output, timestamp)
            if word_path:
                reports_generated.append(f"Word: {word_path}")
        else:
            logger.warning("Word export not available. Install python-docx: pip install python-docx")
    
    # Separate Deliverables (3 documents)
    if args.format in ["deliverables", "all"]:
        if DOCX_AVAILABLE:
            logger.info("Generating deliverable documents...")
            deliverable_paths = generate_all_deliverables(results, args.output, timestamp)
            for path in deliverable_paths:
                reports_generated.append(f"Deliverable: {path}")
        else:
            logger.warning("Word export not available. Install python-docx: pip install python-docx")
    
    # Log generated reports
    logger.info("=" * 60)
    logger.info("Reports generated:")
    for report in reports_generated:
        logger.info(f"  ✓ {report}")
    logger.info("=" * 60)
    
    # Exit with appropriate code
    if len(results['fail']) > 0:
        critical_fails = [f for f in results['fail'] if f.get('severity', '').lower() in ['critical', 'high']]
        if critical_fails:
            logger.warning(f"Found {len(critical_fails)} critical/high severity failures!")
            sys.exit(1)
    
    sys.exit(0)


if __name__ == "__main__":
    main()
