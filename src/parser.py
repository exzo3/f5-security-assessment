import re
from pathlib import Path
from typing import Dict, Any, Optional

# Handle both local and Docker execution
try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("parser")


def parse_bigip_conf(filepath: Path) -> Dict[str, Any]:
    """
    Parses F5 BIG-IP configuration files (bigip.conf, bigip_base.conf, etc.)
    Returns a nested dictionary structure representing the configuration.
    """
    if not filepath.exists():
        logger.warning(f"File not found: {filepath}")
        return {}
    
    logger.info(f"Parsing F5 config: {filepath}")
    
    config = {}
    current_block = []
    current_key = None
    brace_count = 0
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
    except Exception as e:
        logger.error(f"Error reading file {filepath}: {e}")
        return {}
    
    lines = content.split('\n')
    
    for line in lines:
        stripped = line.strip()
        
        # Skip empty lines and comments
        if not stripped or stripped.startswith('#'):
            continue
        
        # Count braces
        open_braces = stripped.count('{')
        close_braces = stripped.count('}')
        
        if brace_count == 0 and open_braces > 0:
            # Start of a new block
            key_match = re.match(r'^([a-zA-Z0-9\-_./\s]+)\s*\{', stripped)
            if key_match:
                current_key = key_match.group(1).strip()
                current_block = [stripped]
                brace_count = open_braces - close_braces
        elif brace_count > 0:
            current_block.append(stripped)
            brace_count += open_braces - close_braces
            
            if brace_count == 0:
                # End of block
                block_content = '\n'.join(current_block)
                config[current_key] = parse_block_content(block_content)
                current_block = []
                current_key = None
        else:
            # Single line setting
            if ' ' in stripped:
                parts = stripped.split(None, 1)
                if len(parts) == 2:
                    config[parts[0]] = parts[1]
    
    return config


def parse_block_content(block: str) -> Dict[str, Any]:
    """Parses the content of a configuration block into key-value pairs."""
    result = {'_raw': block}
    
    # Extract key-value pairs from block
    # Pattern: key value or key { nested }
    lines = block.split('\n')
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith('#'):
            # Check for inline brace block: key { val1 val2 }
            brace_match = re.match(r'^([a-zA-Z0-9\-_]+)\s*\{\s*(.+?)\s*\}$', stripped)
            if brace_match:
                key = brace_match.group(1).strip()
                values = brace_match.group(2).strip().split()
                result[key] = values
                continue

            # Simple key-value extraction
            match = re.match(r'^([a-zA-Z0-9\-_]+)\s+(.+?)$', stripped)
            if match and '{' not in match.group(2):
                result[match.group(1)] = match.group(2).strip()
    
    return result


def parse_sshd_config(filepath: Path) -> Dict[str, Any]:
    """
    Parses SSH daemon configuration file (sshd_config).
    Returns dictionary of SSH settings.
    """
    if not filepath.exists():
        logger.warning(f"sshd_config not found: {filepath}")
        return {}
    
    logger.info(f"Parsing sshd_config: {filepath}")
    
    config = {'_raw': '', '_source': 'sshd_config'}
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            config['_raw'] = content
    except Exception as e:
        logger.error(f"Error reading sshd_config: {e}")
        return {}
    
    for line in content.split('\n'):
        stripped = line.strip()
        
        # Skip empty lines and comments
        if not stripped or stripped.startswith('#'):
            continue
        
        # Parse key-value pairs (space or tab separated)
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            key, value = parts
            config[key.lower()] = value
        elif len(parts) == 1:
            config[parts[0].lower()] = 'yes'  # Flag-style options
    
    return config


def parse_ntp_conf(filepath: Path) -> Dict[str, Any]:
    """
    Parses NTP configuration file.
    Returns dictionary of NTP settings.
    """
    if not filepath.exists():
        logger.warning(f"ntp.conf not found: {filepath}")
        return {}
    
    logger.info(f"Parsing ntp.conf: {filepath}")
    
    config = {'_raw': '', '_source': 'ntp.conf', 'servers': [], 'restrict': []}
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            config['_raw'] = content
    except Exception as e:
        logger.error(f"Error reading ntp.conf: {e}")
        return {}
    
    for line in content.split('\n'):
        stripped = line.strip()
        
        if not stripped or stripped.startswith('#'):
            continue
        
        parts = stripped.split(None, 1)
        if len(parts) >= 1:
            directive = parts[0].lower()
            value = parts[1] if len(parts) > 1 else ''
            
            if directive == 'server':
                config['servers'].append(value)
            elif directive == 'restrict':
                config['restrict'].append(value)
            elif directive == 'disable':
                config['disable_' + value.split()[0] if value else 'unknown'] = True
            else:
                config[directive] = value
    
    return config


def parse_httpd_conf(filepath: Path) -> Dict[str, Any]:
    """
    Parses Apache HTTPD configuration file.
    Returns dictionary of HTTP server settings.
    """
    if not filepath.exists():
        logger.warning(f"httpd.conf not found: {filepath}")
        return {}
    
    logger.info(f"Parsing httpd.conf: {filepath}")
    
    config = {'_raw': '', '_source': 'httpd.conf', 'headers': []}
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            config['_raw'] = content
    except Exception as e:
        logger.error(f"Error reading httpd.conf: {e}")
        return {}
    
    for line in content.split('\n'):
        stripped = line.strip()
        
        if not stripped or stripped.startswith('#'):
            continue
        
        parts = stripped.split(None, 1)
        if len(parts) >= 1:
            directive = parts[0].lower()
            value = parts[1] if len(parts) > 1 else ''
            
            if directive == 'header':
                config['headers'].append(value)
            elif directive == 'sslprotocol':
                config['sslprotocol'] = value
            elif directive == 'sslciphersuite':
                config['sslciphersuite'] = value
            else:
                config[directive] = value
    
    return config


def parse_passwd(filepath: Path) -> Dict[str, Any]:
    """
    Parses /etc/passwd file.
    Returns dictionary with user information for security checks.
    """
    if not filepath.exists():
        logger.warning(f"passwd file not found: {filepath}")
        return {}
    
    logger.info(f"Parsing passwd: {filepath}")
    
    config = {'_raw': '', '_source': 'passwd', 'users': [], 'uid0_users': [], 'shell_users': []}
    
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            config['_raw'] = content
    except Exception as e:
        logger.error(f"Error reading passwd: {e}")
        return {}
    
    for line in content.split('\n'):
        stripped = line.strip()
        
        if not stripped or stripped.startswith('#'):
            continue
        
        parts = stripped.split(':')
        if len(parts) >= 7:
            username = parts[0]
            uid = parts[2]
            shell = parts[6]
            
            user_info = {
                'username': username,
                'uid': uid,
                'gid': parts[3],
                'home': parts[5],
                'shell': shell
            }
            
            config['users'].append(user_info)
            
            # Track UID 0 users (should only be root)
            if uid == '0':
                config['uid0_users'].append(username)
            
            # Track users with interactive shells
            if shell not in ['/sbin/nologin', '/bin/false', '/usr/sbin/nologin']:
                config['shell_users'].append(username)
    
    return config


def parse_all_configs(input_dir: Path) -> Dict[str, Dict[str, Any]]:
    """
    Parses all available configuration files in the input directory.
    Returns dictionary keyed by config file type.
    """
    logger.info(f"Parsing all configs from: {input_dir}")
    
    configs = {}
    
    # TMOS Configuration Files
    tmos_files = [
        ('bigip.conf', 'bigip'),
        ('bigip_base.conf', 'bigip_base'),
        ('bigip_sys.conf', 'bigip_sys'),
        ('bigip_user.conf', 'bigip_user'),
    ]
    
    for filename, key in tmos_files:
        filepath = input_dir / filename
        if filepath.exists():
            configs[key] = parse_bigip_conf(filepath)
            configs[key]['_source'] = filename
    
    # OS Configuration Files
    os_parsers = [
        ('sshd_config', 'sshd', parse_sshd_config),
        ('ntp.conf', 'ntp', parse_ntp_conf),
        ('httpd.conf', 'httpd', parse_httpd_conf),
        ('passwd', 'passwd', parse_passwd),
    ]
    
    for filename, key, parser in os_parsers:
        filepath = input_dir / filename
        if filepath.exists():
            configs[key] = parser(filepath)
    
    # Log summary
    logger.info(f"Parsed {len(configs)} configuration files: {', '.join(configs.keys())}")
    
    return configs


# Backwards compatibility
def parse_config(filepath: Path) -> Dict[str, Any]:
    """Alias for parse_bigip_conf for backwards compatibility."""
    return parse_bigip_conf(filepath)
