# F5 BIG-IP Security Assessment Tool

A containerized CLI application for performing security and compliance assessments on F5 BIG-IP configuration files.

## Features

- 🔍 **Configuration Parsing**: Parse F5 BIG-IP configuration files (`bigip.conf`)
- 📋 **Rule-Based Evaluation**: Flexible YAML-based security rules
- 📊 **PDF Reporting**: Generate professional A4 security assessment reports
- 🐳 **Docker Ready**: Optimized multi-stage Docker build

## Quick Start

### Using Docker (Recommended)

```bash
# Build the image
docker build -t f5-security-assessment .

# Run assessment
docker run -v ./input:/app/input -v ./output:/app/output f5-security-assessment

# With custom rules
docker run -v ./input:/app/input -v ./output:/app/output -v ./my-rules.yaml:/app/rules.yaml f5-security-assessment
```

### Local Development

```bash
# Install dependencies
pip install -r requirements.txt

# Run assessment
python src/main.py --input ./input --output ./output --rules ./rules.yaml
```

## Usage

```
python src/main.py [OPTIONS]

Options:
  -i, --input PATH    Input directory containing config files (default: /app/input)
  -o, --output PATH   Output directory for reports (default: /app/output)
  -r, --rules PATH    Path to rules.yaml (default: /app/rules.yaml)
  -t, --target NAME   Target configuration file name (default: bigip.conf)
  -h, --help          Show help message
```

## Project Structure

```
f5-security-assessment/
├── Dockerfile           # Multi-stage Docker build
├── requirements.txt     # Python dependencies
├── rules.yaml           # Security rules definition
├── input/               # Input configuration files
│   └── bigip.conf       # Example F5 configuration
├── src/
│   ├── __init__.py      # Package marker
│   ├── main.py          # CLI entrypoint & orchestration
│   ├── parser.py        # F5 config file parser
│   ├── evaluator.py     # Rule evaluation engine
│   ├── reporter.py      # PDF report generator
│   └── utils.py         # Logging utilities
└── templates/
    └── report.html      # Jinja2 HTML report template
```

## Writing Custom Rules

Rules are defined in YAML format with the following structure:

```yaml
rules:
  - id: "CIS-1.1"
    title: "Ensure SSH Access is restricted"
    severity: "High"           # High, Medium, Low
    category: "Management"
    check_type: "regex_match"  # regex_match, regex_check, exists, not_exists
    pattern: "sshd include"    # Pattern to find in config
    expected_value: "allow"    # Expected value (regex)
    remediation: "Modify sys sshd include to restrict access."
```

### Check Types

| Type | Description |
|------|-------------|
| `regex_match` | Find pattern in config and verify value matches expected regex |
| `regex_check` | Verify the found value matches expected pattern |
| `exists` | Check that the configuration pattern exists |
| `not_exists` | Check that the configuration pattern does NOT exist |

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | All checks passed |
| 1 | Configuration/runtime error |
| 2 | One or more security checks failed |

## Output

The tool generates a PDF report (`F5_Security_Assessment_Report.pdf`) containing:

- Executive summary with security score
- Critical findings with remediation guidance
- Passed checks summary
- Evidence for each finding

## Requirements

- Python 3.11+
- WeasyPrint dependencies (Pango, Cairo) for PDF generation

## License

MIT License
