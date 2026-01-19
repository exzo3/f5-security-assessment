from pathlib import Path

path = Path("templates/report.html")
content = path.read_text(encoding="utf-8")

# Fix the specific pattern
if "{ {" in content or "} }" in content:
    print("Found invalid Jinja delimiters. Fixing...")
    new_content = content.replace("{ {", "{{").replace("} }", "}}")
    path.write_text(new_content, encoding="utf-8")
    print("Fixed.")
else:
    print("No invalid delimiters found.")
