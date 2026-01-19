"""
F5 BIG-IP iControl REST API Client for Security Assessment.

This module provides a REST API interface to F5 BIG-IP devices,
supporting the same queries as the TMSH-based connector.
"""
import os
import json
import urllib3
from typing import Dict, Any, Tuple, Optional, List

# Disable SSL warnings for self-signed certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Check for requests library
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

# Handle both local and Docker execution
try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("f5_api_client")


class F5APIClient:
    """
    F5 BIG-IP iControl REST API client.
    
    Provides methods to query F5 configuration via REST API,
    returning data in a format compatible with the evaluator.
    """
    
    # Mapping of TMSH queries to REST API endpoints
    API_ENDPOINTS = {
        "list auth source": "/mgmt/tm/auth/source",
        "list auth remote-user": "/mgmt/tm/auth/remote-user",
        "list auth password-policy": "/mgmt/tm/auth/password-policy",
        "list auth user": "/mgmt/tm/auth/user",
        "list auth user root": "/mgmt/tm/auth/user/root",
        "list auth user admin": "/mgmt/tm/auth/user/admin",
        "list auth radius-server": "/mgmt/tm/auth/radius-server",
        "list sys httpd": "/mgmt/tm/sys/httpd",
        "list sys httpd ssl-protocol": "/mgmt/tm/sys/httpd",
        "list sys httpd allow": "/mgmt/tm/sys/httpd",
        "list sys sshd": "/mgmt/tm/sys/sshd",
        "list sys sshd include": "/mgmt/tm/sys/sshd",
        "list sys sshd allow": "/mgmt/tm/sys/sshd",
        "list sys snmp": "/mgmt/tm/sys/snmp",
        "list sys ntp": "/mgmt/tm/sys/ntp",
        "list sys syslog": "/mgmt/tm/sys/syslog",
        "list sys global-settings": "/mgmt/tm/sys/global-settings",
        "list sys log-config": "/mgmt/tm/sys/log-config",
        "list sys service": "/mgmt/tm/sys/service",
        "list sys db": "/mgmt/tm/sys/db",
        "list cli global-settings": "/mgmt/tm/cli/global-settings",
        "list net self": "/mgmt/tm/net/self",
        "list net self-allow": "/mgmt/tm/net/self-allow",
        "list cm device": "/mgmt/tm/cm/device",
        "list ltm profile client-ssl": "/mgmt/tm/ltm/profile/client-ssl",
        "list security firewall policy": "/mgmt/tm/security/firewall/policy",
        "list asm policy": "/mgmt/tm/asm/policies",
        "list apm profile access": "/mgmt/tm/apm/profile/access",
    }
    
    def __init__(self):
        """Initialize the API client."""
        self.session: Optional[requests.Session] = None
        self.base_url: str = ""
        self.connected: bool = False
        self.host: str = ""
    
    def connect(self, host: str, username: str, password: str, port: int = 443) -> bool:
        """
        Connect to F5 BIG-IP via REST API.
        
        Args:
            host: Management IP or hostname
            username: Admin username
            password: Admin password
            port: HTTPS port (default 443)
            
        Returns:
            True if connection successful, False otherwise
        """
        if not REQUESTS_AVAILABLE:
            logger.error("requests library not installed. Install with: pip install requests")
            return False
        
        self.host = host
        self.base_url = f"https://{host}:{port}"
        
        logger.info(f"Connecting to F5 REST API at {self.base_url}...")
        
        try:
            self.session = requests.Session()
            self.session.auth = (username, password)
            self.session.verify = False  # Skip SSL verification for self-signed certs
            self.session.headers.update({
                'Content-Type': 'application/json',
            })
            
            # Test connection with a simple query
            response = self.session.get(
                f"{self.base_url}/mgmt/tm/sys/version",
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                version = data.get('entries', {})
                # Extract version info
                for key, value in version.items():
                    if 'nestedStats' in value:
                        stats = value['nestedStats']['entries']
                        ver = stats.get('Version', {}).get('description', 'Unknown')
                        build = stats.get('Build', {}).get('description', '')
                        logger.info(f"Connected to F5 BIG-IP {ver} Build {build}")
                        break
                
                self.connected = True
                logger.info(f"✓ REST API connection established to {host}")
                return True
            
            elif response.status_code == 401:
                logger.error("Authentication failed. Check username/password.")
                return False
            else:
                logger.error(f"Connection failed with status {response.status_code}")
                return False
                
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Connection error: {e}")
            return False
        except requests.exceptions.Timeout:
            logger.error("Connection timeout")
            return False
        except Exception as e:
            logger.error(f"Unexpected error: {e}")
            return False
    
    def disconnect(self):
        """Close the API session."""
        if self.session:
            self.session.close()
            self.session = None
        self.connected = False
        logger.info(f"Disconnected from {self.host}")
    
    def get(self, endpoint: str) -> Tuple[bool, Any]:
        """
        Execute a GET request to the specified endpoint.
        
        Args:
            endpoint: API endpoint path (e.g., /mgmt/tm/sys/httpd)
            
        Returns:
            Tuple of (success: bool, data: dict or error message)
        """
        if not self.connected or not self.session:
            return False, "Not connected to F5"
        
        try:
            url = f"{self.base_url}{endpoint}"
            response = self.session.get(url, timeout=30)
            
            if response.status_code == 200:
                return True, response.json()
            elif response.status_code == 404:
                return False, f"Endpoint not found: {endpoint}"
            elif response.status_code == 401:
                return False, "Authentication expired"
            else:
                return False, f"Error {response.status_code}: {response.text}"
                
        except Exception as e:
            return False, str(e)
    
    def execute_query(self, tmsh_query: str) -> Tuple[bool, str]:
        """
        Execute a query using the REST API equivalent.
        
        This method maps TMSH queries to REST API endpoints and
        returns the result in a text format similar to TMSH output.
        
        Args:
            tmsh_query: TMSH-style query (e.g., "list sys httpd")
            
        Returns:
            Tuple of (success: bool, output: str)
        """
        # Normalize the query
        query = tmsh_query.strip().lower()
        
        # Remove 'all-properties' suffix if present
        query = query.replace(" all-properties", "")
        
        # Find matching endpoint
        endpoint = None
        for pattern, ep in self.API_ENDPOINTS.items():
            if query.startswith(pattern) or pattern.startswith(query):
                endpoint = ep
                break
        
        if not endpoint:
            # Try to construct endpoint from query
            parts = query.replace("list ", "").split()
            endpoint = "/mgmt/tm/" + "/".join(parts)
            logger.debug(f"Constructed endpoint: {endpoint}")
        
        # Execute the request
        success, data = self.get(endpoint)
        
        if not success:
            return False, str(data)
        
        # Extract the wrapper name from the query (e.g., "list sys httpd" -> "sys httpd")
        wrapper = query.replace("list ", "").strip()
        
        # Convert JSON to text format similar to TMSH output
        output = self._json_to_tmsh_format(data, wrapper_name=wrapper)
        return True, output
    
    @staticmethod
    def _camel_to_kebab(name: str) -> str:
        """Convert camelCase to kebab-case (e.g., sslProtocol -> ssl-protocol)."""
        import re
        # Insert hyphen before uppercase letters and lowercase them
        result = re.sub(r'([a-z])([A-Z])', r'\1-\2', name)
        return result.lower()
    
    def _json_to_tmsh_format(self, data: Any, wrapper_name: str = "", indent: int = 0) -> str:
        """
        Convert JSON API response to TMSH-like text format.
        
        This makes the output compatible with existing regex-based
        evaluation logic in the evaluator.
        """
        lines = []
        prefix = "    " * indent
        
        if isinstance(data, dict):
            # Handle F5 API response structure
            if 'items' in data:
                # Collection of items - add wrapper for each
                for item in data['items']:
                    item_name = item.get('name', item.get('fullPath', ''))
                    item_wrapper = f"{wrapper_name} {item_name}" if wrapper_name else item_name
                    lines.append(self._json_to_tmsh_format(item, item_wrapper, indent))
            elif 'entries' in data:
                # Nested stats structure
                for key, value in data['entries'].items():
                    if isinstance(value, dict) and 'nestedStats' in value:
                        lines.append(f"{prefix}{key} {{")
                        lines.append(self._json_to_tmsh_format(value['nestedStats'], "", indent + 1))
                        lines.append(f"{prefix}}}")
                    else:
                        lines.append(f"{prefix}{self._camel_to_kebab(key)} {value}")
            else:
                # Regular object - add wrapper block
                if wrapper_name:
                    lines.append(f"{prefix}{wrapper_name} {{")
                    indent += 1
                    prefix = "    " * indent
                
                for key, value in data.items():
                    if key in ('kind', 'selfLink', 'generation', 'name', 'fullPath'):
                        continue  # Skip metadata
                    
                    # Convert camelCase key to kebab-case
                    kebab_key = self._camel_to_kebab(key)
                    
                    if isinstance(value, dict):
                        # Check if it's a reference (link only)
                        if 'link' in value and len(value) == 1:
                            continue  # Skip reference links
                        lines.append(f"{prefix}{kebab_key} {{")
                        lines.append(self._json_to_tmsh_format(value, "", indent + 1))
                        lines.append(f"{prefix}}}")
                    elif isinstance(value, list):
                        items_str = " ".join(str(v) for v in value)
                        lines.append(f"{prefix}{kebab_key} {{ {items_str} }}")
                    else:
                        lines.append(f"{prefix}{kebab_key} {value}")
                
                if wrapper_name:
                    indent -= 1
                    prefix = "    " * indent
                    lines.append(f"{prefix}}}")
        
        elif isinstance(data, list):
            for item in data:
                lines.append(self._json_to_tmsh_format(item, wrapper_name, indent))
        
        else:
            lines.append(f"{prefix}{data}")
        
        return "\n".join(lines)
    
    @staticmethod
    def get_credentials() -> Tuple[str, str]:
        """
        Get credentials from environment or prompt.
        
        Returns:
            Tuple of (username, password)
        """
        username = os.environ.get('F5_USERNAME', '')
        password = os.environ.get('F5_PASSWORD', '')
        
        if not username:
            username = input("F5 Username: ")
        if not password:
            import getpass
            password = getpass.getpass("F5 Password: ")
        
        return username, password


# For backwards compatibility with F5Connector interface
def create_api_client() -> F5APIClient:
    """Factory function to create an API client instance."""
    return F5APIClient()
