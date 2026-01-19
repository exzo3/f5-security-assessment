"""
F5 Connector - SSH connection to F5 BIG-IP devices
Connects via SSH to execute TMSH commands for live configuration verification.
"""
import re
import getpass
from typing import Dict, List, Any, Optional, Tuple
from pathlib import Path
import os

try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("f5_connector")

# Try to import paramiko
try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False
    logger.warning("Paramiko not available. Install with: pip install paramiko")


class F5Connector:
    """
    SSH connector for F5 BIG-IP devices.
    Extracts management IPs from config files and executes TMSH commands.
    """
    
    def __init__(self, timeout: int = 30):
        self.timeout = timeout
        self.client: Optional[paramiko.SSHClient] = None
        self.connected_host: Optional[str] = None
        self.username: Optional[str] = None
        self.password: Optional[str] = None
        
    @staticmethod
    def extract_management_ips(configs: Dict[str, Any]) -> List[Dict[str, str]]:
        """
        Extracts management IPs from parsed config files.
        Looks for 'cm device' blocks with 'management-ip' attribute.
        
        Returns list of dicts with hostname and ip.
        """
        devices = []
        
        # Check bigip_base config for cm device blocks
        for config_name in ['bigip_base', 'bigip']:
            if config_name not in configs:
                continue
                
            config = configs[config_name]
            for key, value in config.items():
                # Look for 'cm device' keys
                if key.startswith('cm device'):
                    hostname = key.replace('cm device ', '').strip()
                    if isinstance(value, dict):
                        mgmt_ip = value.get('management-ip')
                        if mgmt_ip:
                            devices.append({
                                'hostname': hostname,
                                'ip': mgmt_ip,
                                'self_device': value.get('self-device', 'false') == 'true'
                            })
                    elif isinstance(value, str) and '_raw' in str(value):
                        # Parse from raw content
                        raw = value if isinstance(value, str) else str(value)
                        ip_match = re.search(r'management-ip\s+(\d+\.\d+\.\d+\.\d+)', raw)
                        if ip_match:
                            devices.append({
                                'hostname': hostname,
                                'ip': ip_match.group(1),
                                'self_device': 'self-device true' in raw
                            })
        
        logger.info(f"Found {len(devices)} F5 devices with management IPs")
        for d in devices:
            logger.info(f"  - {d['hostname']}: {d['ip']} {'(self)' if d.get('self_device') else ''}")
            
        return devices
    
    @staticmethod
    def prompt_credentials() -> Tuple[str, str]:
        """Prompts user for F5 credentials."""
        print("\n" + "="*50)
        print("🔐 Conexión SSH a F5 BIG-IP")
        print("="*50)
        username = input("Usuario F5: ")
        password = getpass.getpass("Contraseña F5: ")
        return username, password
    
    @staticmethod
    def get_credentials() -> Tuple[str, str]:
        """
        Get credentials from environment variables or prompt user.
        Prioritizes F5_USERNAME and F5_PASSWORD environment variables.
        """
        username = os.environ.get('F5_USERNAME')
        password = os.environ.get('F5_PASSWORD')
        
        if username and password:
            logger.info("Using credentials from environment variables")
            return username, password
            
        return F5Connector.prompt_credentials()
    
    
    def connect(self, host: str, username: str, password: str, port: int = 22) -> bool:
        """
        Establishes SSH connection to F5 device.
        
        Args:
            host: Management IP or hostname
            username: F5 username
            password: F5 password
            port: SSH port (default 22)
            
        Returns:
            True if connection successful, False otherwise
        """
        if not PARAMIKO_AVAILABLE:
            logger.error("Paramiko is not installed. Cannot connect via SSH.")
            return False
            
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            logger.info(f"Connecting to F5 at {host}:{port}...")
            self.client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=self.timeout,
                allow_agent=False,
                look_for_keys=False
            )
            
            self.connected_host = host
            self.username = username
            self.password = password
            
            # Detect shell mode (Bash vs TMSH)
            self._detect_shell_mode()
            
            logger.info(f"✓ Connected to {host} (Mode: {self.shell_mode})")
            return True
            
        except paramiko.AuthenticationException:
            logger.error(f"Authentication failed for {username}@{host}")
            return False
        except paramiko.SSHException as e:
            logger.error(f"SSH error connecting to {host}: {e}")
            return False
        except Exception as e:
            logger.error(f"Connection error to {host}: {e}")
            return False

    def _detect_shell_mode(self):
        """
        Detects if the user shell is Bash or TMSH.
        Sets self.shell_mode to 'bash' or 'tmsh'.
        """
        if not self.client:
            return
            
        print("   DEBUG: Detecting shell mode...")
        # Try running a TMSH command directly without prefix
        # If it works, we are in TMSH shell. If invalid command, likely Bash.
        # "show sys version" is safe and standard.
        try:
            stdin, stdout, stderr = self.client.exec_command("show sys version", timeout=5)
            output = stdout.read().decode('utf-8').strip()
            error = stderr.read().decode('utf-8').strip()
            
            # If output contains product version info, it's TMSH
            if "Sys::Version" in output or "Product" in output:
                self.shell_mode = 'tmsh'
                print("   DEBUG: Detected TMSH shell")
                logger.debug("Detected TMSH shell")
            else:
                self.shell_mode = 'bash'
                print("   DEBUG: Detected Bash shell (fallback)")
                logger.debug("Detected Bash shell (defaulting)")
        except Exception as e:
            self.shell_mode = 'bash'
            print(f"   DEBUG: Error detecting shell: {e}")
            logger.debug("Error checking shell, defaulting to Bash")
    
    def disconnect(self):
        """Closes SSH connection."""
        if self.client:
            self.client.close()
            logger.info(f"Disconnected from {self.connected_host}")
            self.client = None
            self.connected_host = None
            self.shell_mode = 'bash' # Reset
    
    # Allowed read-only commands for safety
    ALLOWED_COMMANDS = ['show', 'list']
    
    def execute_tmsh(self, command: str) -> Tuple[bool, str]:
        """
        Executes a TMSH command on the connected F5 device.
        SECURITY: Only 'show' and 'list' commands are allowed.
        
        Args:
            command: TMSH command (without 'tmsh' prefix)
            
        Returns:
            Tuple of (success, output)
        """
        if not self.client:
            return False, "Not connected to any F5 device"
        
        # Remove tmsh prefix if present for validation
        cmd_clean = command.strip()
        if cmd_clean.lower().startswith('tmsh '):
            cmd_clean = cmd_clean[5:].strip()
        
        # SECURITY: Validate command is read-only (show/list only)
        cmd_lower = cmd_clean.lower()
        is_allowed = any(cmd_lower.startswith(allowed) for allowed in self.ALLOWED_COMMANDS)
        
        if not is_allowed:
            logger.warning(f"Comando bloqueado por seguridad: {command}")
            logger.warning(f"Solo se permiten comandos: {', '.join(self.ALLOWED_COMMANDS)}")
            return False, f"Comando no permitido. Solo se aceptan: {', '.join(self.ALLOWED_COMMANDS)}"
        
        # FORCE 'all-properties' as per user request
        # Ensure we don't duplicate it if already present
        # Exception: some commands like 'list sys httpd ssl-protocol' don't support it
        if 'all-properties' not in cmd_clean:
             # List of commands that do NOT support 'all-properties'
            excluded_commands = [
                'list sys httpd ssl-protocol',
                'list sys httpd allow',
                'list sys sshd allow',
                'list sys sshd include',
                'list sys db'
            ]
            
            if not any(excluded in cmd_clean for excluded in excluded_commands):
                cmd_clean += " all-properties"
        
        # Apply prefix based on detected shell
        if getattr(self, 'shell_mode', 'bash') == 'bash':
            full_command = f"tmsh {cmd_clean}"
        else:
            full_command = cmd_clean
        
        try:
            logger.debug(f"Executing: {full_command}")
            stdin, stdout, stderr = self.client.exec_command(full_command, timeout=self.timeout)
            
            output = stdout.read().decode('utf-8').strip()
            error = stderr.read().decode('utf-8').strip()
            
            if error and 'warning' not in error.lower():
                logger.warning(f"TMSH error: {error}")
                return False, error
            
            return True, output
            
        except Exception as e:
            logger.error(f"Error executing TMSH command: {e}")
            return False, str(e)
    
    def get_config_value(self, tmsh_query: str) -> Tuple[bool, str]:
        """
        Gets a configuration value using TMSH query.
        
        Args:
            tmsh_query: TMSH list/show command
            
        Returns:
            Tuple of (success, value)
        """
        return self.execute_tmsh(tmsh_query)
    
    def verify_connection(self) -> bool:
        """Verifies connection is active by running a simple command."""
        if not self.client:
            return False
        success, output = self.execute_tmsh("show sys version")
        return success and 'Version' in output


def get_live_config(configs: Dict[str, Any], tmsh_query: str, 
                    username: str = None, password: str = None,
                    target_ip: str = None) -> Tuple[bool, str]:
    """
    Convenience function to get live config from F5.
    
    Args:
        configs: Parsed config dictionary (to extract management IPs)
        tmsh_query: TMSH command to execute
        username: F5 username (prompts if not provided)
        password: F5 password (prompts if not provided)
        target_ip: Specific IP to connect to (auto-detects if not provided)
        
    Returns:
        Tuple of (success, output)
    """
    connector = F5Connector()
    
    # Get credentials if not provided
    if not username or not password:
        username, password = F5Connector.prompt_credentials()
    
    # Get target IP
    if not target_ip:
        devices = F5Connector.extract_management_ips(configs)
        if not devices:
            return False, "No se encontraron IPs de gestión en la configuración"
        # Prefer self-device, otherwise use first device
        target = next((d for d in devices if d.get('self_device')), devices[0])
        target_ip = target['ip']
    
    # Connect and execute
    if not connector.connect(target_ip, username, password):
        return False, f"No se pudo conectar a {target_ip}"
    
    try:
        success, output = connector.get_config_value(tmsh_query)
        return success, output
    finally:
        connector.disconnect()
