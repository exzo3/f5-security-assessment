#!/usr/bin/env python
"""Test F5 API endpoint for user role log access configuration."""
import sys
import os
sys.path.insert(0, os.path.join(os.getcwd(), 'src'))

from f5_api_client import F5APIClient

username = 'rvalle'
password = '7355230RR.##'
host = '10.120.250.29'

api = F5APIClient()
if not api.connect(host, username, password):
    print("API connection failed")
    sys.exit(1)

# Test endpoints for user role log access
endpoints = [
    "/mgmt/tm/auth/partition",
    "/mgmt/tm/auth/role",
    "/mgmt/tm/auth/remote-role",
    "/mgmt/tm/sys/db/ui.advisory.enabled",
    "/mgmt/tm/sys/db/log.local.access.level",
    "/mgmt/tm/sys/db",  # Get all db variables
]

for endpoint in endpoints:
    print(f"\n{'='*60}")
    print(f"ENDPOINT: {endpoint}")
    print('='*60)
    success, data = api.get(endpoint)
    if success:
        import json
        output = json.dumps(data, indent=2)
        if 'items' in data and len(data['items']) > 20:
            # For db, filter out to show structure
            output = json.dumps(data, indent=2)[:2000]
        print(output[:2000])
    else:
        print(f"Error: {data}")

api.disconnect()
