#!/usr/bin/env python
"""Test live TMSH queries for failing controls."""
import sys
import os
sys.path.insert(0, os.path.join(os.getcwd(), 'src'))

os.environ['F5_USERNAME'] = 'rvalle'
os.environ['F5_PASSWORD'] = '7355230RR.##'

from f5_connector import F5Connector

# Connect
connector = F5Connector()
if not connector.connect('10.120.250.29', 'rvalle', '7355230RR.##'):
    print("FAILED TO CONNECT")
    sys.exit(1)

print("Connected successfully!\n")

# Test queries for failing controls
queries = [
    ("CIS-6.3-OneLine", "list sys db ui.logaccess.* one-line"),
]

for rule_id, query in queries:
    print(f"{'='*60}")
    print(f"[{rule_id}] Query: {query}")
    print(f"{'='*60}")
    success, output = connector.execute_tmsh(query)
    if success:
        print(f"OUTPUT:\n{output}")
    else:
        print(f"ERROR: {output}")
    print()

connector.disconnect()
