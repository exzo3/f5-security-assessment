#!/usr/bin/env python
"""Test F5 API endpoint for log access configuration."""
import sys
import os
sys.path.insert(0, os.path.join(os.getcwd(), 'src'))

from f5_api_client import F5APIClient

username = 'rvalle'
password = '7355230RR.##'
host = '10.120.250.29'

# Connect via API
api = F5APIClient()
if not api.connect(host, username, password):
    print("API connection failed")
    sys.exit(1)

# Test different endpoints for log access
endpoints = [
    "/mgmt/tm/sys/log-config",
    "/mgmt/tm/sys/log-config/publisher",
    "/mgmt/tm/sys/syslog",
    "/mgmt/tm/auth/user-role",
    "/mgmt/tm/sys/db/log.audit.forward",
]

for endpoint in endpoints:
    print(f"\n{'='*60}")
    print(f"ENDPOINT: {endpoint}")
    print('='*60)
    success, data = api.get(endpoint)
    if success:
        import json
        print(json.dumps(data, indent=2)[:1000])
    else:
        print(f"Error: {data}")

api.disconnect()
