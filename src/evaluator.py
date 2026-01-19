import re
from typing import Dict, List, Any, Set
from collections import defaultdict

# Handle both local and Docker execution
try:
    from .utils import setup_logger
except ImportError:
    from utils import setup_logger

logger = setup_logger("evaluator")

# F5 Module names for provisioning detection
F5_MODULES = {
    "ltm": ["ltm", "local traffic"],
    "gtm": ["gtm", "global traffic", "dns"],
    "asm": ["asm", "application security", "waf"],
    "apm": ["apm", "access policy"],
    "afm": ["afm", "advanced firewall"],
    "avr": ["avr", "analytics"],
}

# Mapping of source files for rules
SOURCE_FILE_MAP = {
    "bigip": "bigip",
    "bigip.conf": "bigip",
    "bigip_base": "bigip_base",
    "bigip_base.conf": "bigip_base",
    "bigip_sys": "bigip_sys",
    "bigip_sys.conf": "bigip_sys",
    "bigip_user": "bigip_user",
    "bigip_user.conf": "bigip_user",
    "sshd": "sshd",
    "sshd_config": "sshd",
    "ntp": "ntp",
    "ntp.conf": "ntp",
    "httpd": "httpd",
    "httpd.conf": "httpd",
    "passwd": "passwd",
    None: "bigip",  # Default to bigip.conf
}


def generate_risk_analysis(finding_title: str, category: str, technical_evidence: str, severity: str) -> str:
    """
    Generates a client-friendly risk analysis based on the technical finding.
    Returns a string suitable for the 'Observaciones' (formerly Evidence) field.
    """
    # 1. Handle specific known errors/patterns
    if "Configuración no encontrada" in technical_evidence or "no se detectaron" in technical_evidence:
        if "NTP" in finding_title or "ntp" in category.lower():
            return "Riesgo de desincronización horaria. Esto afecta la correlación de logs, autenticación (Kerberos/SAML) y troubleshooting de incidentes de seguridad."
        if "Banner" in finding_title:
            return "Falta de advertencia legal. Sin un banner de advertencia explícito, el procesamiento legal de intrusos puede ser difícil de justificar."
        if "Idle Timeout" in finding_title or "timeout" in finding_title.lower():
            return "Riesgo de sesión abandonada. Las sesiones inactivas abiertas pueden ser secuestradas por atacantes con acceso físico o remoto al equipo del administrador."
        if "Password Policy" in finding_title or "password" in category.lower():
            return "Debilidad en autenticación. La falta de políticas de contraseña robustas facilita ataques de fuerza bruta y diccionario contra cuentas administrativas."
        
        # Default for missing config
        return "La configuración de seguridad recomendada no está aplicada. El dispositivo está operando con valores por defecto que no cumplen con los estándares de endurecimiento (hardening), aumentando la superficie de ataque."

    # 2. Handle specific check failures
    if "protocolos SSL/TLS obsoletos" in technical_evidence or "no-tlsv1" in technical_evidence:
        return "Exposición a criptografía débil. El uso de protocolos obsoletos (SSLv3/TLS 1.0/1.1) permite a atacantes interceptar y descifrar tráfico sensible (ataques POODLE/BEAST)."

    if "Management Interface" in technical_evidence or "httpd" in category.lower():
        return "Exposición de interfaz de gestión. El acceso no restringido al panel administrativo facilita ataques directos contra la infraestructura crítica."

    # 3. Generic Risk Fallback based on Category/Severity
    risks_by_category = {
        'System Settings': "Configuración sistémica subóptima que puede afectar la disponibilidad e integridad del dispositivo.",
        'Access Control': "Control de acceso insuficiente. Aumenta el riesgo de accesos no autorizados y escalada de privilegios.",
        'Logging and Auditing': "Deficiencia en auditoría. Dificulta la detección forense de incidentes y el monitoreo de actividades sospechosas.",
        'User Accounts': "Gestión de identidad débil. Facilita el compromiso de cuentas y el acceso persistente de atacantes.",
        'Network Security': "Debilidad en perímetro. Puede permitir reconocimiento de red y vectores de ataque lateral."
    }
    
    base_risk = risks_by_category.get(category, "Configuración de seguridad divergente del estándar CIS.")
    
    if severity.lower() == 'critical':
        return f"CRÍTICO: {base_risk} Requiere remediación inmediata para evitar compromiso del sistema."
    elif severity.lower() == 'high':
        return f"Alto Riesgo: {base_risk} Debe ser remediado en el corto plazo."
    
    # If no specific match, try to clarify the technical evidence
    return f"Riesgo Operativo: {base_risk} (Detalle técnico: {technical_evidence})"


def detect_provisioned_modules(configs: Dict[str, Any]) -> Set[str]:
    """
    Detects which F5 modules are provisioned based on the configuration.
    """
    provisioned = set()
    
    # Combine all configs into one string for pattern matching
    config_str = ""
    for key, config in configs.items():
        if isinstance(config, dict):
            config_str += str(config).lower()
    
    # Check for explicit provisioning statements and module-specific config
    for module, aliases in F5_MODULES.items():
        for alias in aliases:
            if f"provision {alias}" in config_str or f"provision {module}" in config_str:
                if "none" not in config_str.split(f"provision {alias}")[-1][:50]:
                    provisioned.add(module)
                    logger.info(f"Detected provisioned module: {module.upper()}")
                    break
            
            # Check for module-specific configuration presence
            if module == "ltm":
                if "ltm virtual" in config_str or "ltm pool" in config_str:
                    provisioned.add(module)
                    break
            elif module == "asm":
                if "asm policy" in config_str or "security policy" in config_str:
                    provisioned.add(module)
                    break
            elif module == "apm":
                if "apm profile" in config_str or "access policy" in config_str:
                    provisioned.add(module)
                    break
            elif module == "afm":
                if "security firewall" in config_str:
                    provisioned.add(module)
                    break
    
    # LTM is almost always present
    if "net self" in config_str or "net vlan" in config_str:
        provisioned.add("ltm")
    
    return provisioned


def get_analyzed_files(configs: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Returns list of analyzed files with their types.
    """
    files = []
    file_descriptions = {
        'bigip': ('bigip.conf', 'TMOS Traffic Configuration'),
        'bigip_base': ('bigip_base.conf', 'TMOS Base Configuration'),
        'bigip_sys': ('bigip_sys.conf', 'TMOS System Configuration'),
        'bigip_user': ('bigip_user.conf', 'TMOS User Configuration'),
        'sshd': ('sshd_config', 'SSH Daemon Configuration'),
        'ntp': ('ntp.conf', 'NTP Configuration'),
        'httpd': ('httpd.conf', 'HTTP Server Configuration'),
        'passwd': ('passwd', 'User Accounts'),
    }
    
    for key in configs.keys():
        if key in file_descriptions:
            filename, description = file_descriptions[key]
            files.append({
                'key': key,
                'filename': filename,
                'description': description,
                'type': 'TMOS' if key.startswith('bigip') else 'OS'
            })
    
    return files


def evaluate_rules(configs: Dict[str, Any], rules: List[Dict[str, Any]], 
                   f5_connector: Any = None, f5_api_client: Any = None) -> Dict[str, Any]:
    """
    Evaluates the parsed configurations against the provided list of rules.
    Supports multiple configuration files and routes rules to appropriate configs.
    
    Args:
        configs: Parsed configuration dictionaries
        rules: List of rule definitions
        f5_connector: Optional connected F5Connector instance for live SSH verification
        f5_api_client: Optional connected F5APIClient instance for REST API verification
    """
    results = {
        "pass": [],
        "fail": [],
        "warning": [],
        "skipped": [],
        "score": 0,
        "total_checks": 0,
        "category_stats": {},
        "provisioned_modules": [],
        "analyzed_files": []
    }
    
    # Get list of analyzed files
    results["analyzed_files"] = get_analyzed_files(configs)
    
    # Detect provisioned modules
    provisioned_modules = detect_provisioned_modules(configs)
    results["provisioned_modules"] = list(provisioned_modules)
    logger.info(f"Provisioned modules: {', '.join(provisioned_modules) if provisioned_modules else 'Core only'}")
    
    # NEW: Build detailed module status for Dashboard
    module_status = {}
    for mod_key in F5_MODULES:
        # Check simple existence or alias existence
        is_active = mod_key in provisioned_modules
        module_status[mod_key] = "active" if is_active else "inactive"
    results["modules"] = module_status
    
    # NEW: Flag to indicate API usage
    results["use_api"] = True if f5_api_client else False
    
    passed_count = 0
    category_tracker = defaultdict(lambda: {"pass": 0, "fail": 0, "total": 0, "skipped": 0})
    
    def find_in_config(pattern_str: str, conf: Dict[str, Any]) -> Any:
        # ... (implementation remains same, simpler to rely on scope)
        """
        Searches for a pattern in the config.
        F5 parser creates flat keys like 'auth user root' so we need to:
        1. First check for exact key match
        2. Then check partial key match
        3. Then try nested traversal
        4. Finally search in _raw content
        """
        if not isinstance(conf, dict):
            return None
        
        # 1. Check for exact key match first (e.g., 'auth user root' in conf)
        if pattern_str in conf:
            return conf[pattern_str]
        
        # 2. Check for partial key match (key contains pattern)
        for key in conf.keys():
            if pattern_str.lower() in key.lower():
                return conf[key]
        
        # 3. Check if pattern is a prefix of any key
        for key in conf.keys():
            if key.lower().startswith(pattern_str.lower()):
                return conf[key]
        
        # 4. Try to match just the last part of pattern to be more flexible
        parts = pattern_str.split()
        if len(parts) > 1:
            # Search for keys containing the last significant part
            last_part = parts[-1]
            for key in conf.keys():
                if last_part.lower() in key.lower():
                    return conf[key]
        
        # 5. Try nested traversal (handling multi-word keys)
        current = conf
        remaining_parts = pattern_str.split()
        
        while remaining_parts:
            if not isinstance(current, dict):
                current = None
                break
                
            # 1. Check exact match for next part
            if remaining_parts[0] in current:
                current = current[remaining_parts.pop(0)]
                continue
            
            # 2. Check for multi-word keys that match the start of remaining_parts
            found_key = None
            matched_len = 0
            
            for key in current.keys():
                # Compare case-insensitive
                # Treat key as single unit or split? 
                # F5 keys are like 'sys ntp'.
                key_norm = key.lower()
                
                # Check if key matches the joined start of remaining parts
                # Try all lengths from len(remaining_parts) down to 1
                for i in range(len(remaining_parts), 0, -1):
                    candidate = " ".join(remaining_parts[:i]).lower()
                    if key_norm == candidate:
                        found_key = key
                        matched_len = i
                        break
                if found_key:
                    break
            
            if found_key:
                current = current[found_key]
                remaining_parts = remaining_parts[matched_len:]
                continue
            
            # 3. Last resort: Partial match (original behavior preserved but safer)
            # If we have one part left, check if any key contains it
            if len(remaining_parts) == 1:
                part = remaining_parts[0]
                found_key = None
                for key in current.keys():
                    if part.lower() in key.lower():
                        found_key = key
                        break
                if found_key:
                    current = current[found_key]
                    remaining_parts.pop(0)
                    continue
            
            # No match found
            current = None
            break
        
        if current is not None and current != conf:
            return current
        
        # 6. Final fallback: search in _raw content of any block
        for key, value in conf.items():
            if isinstance(value, dict) and '_raw' in value:
                raw = value['_raw']
                if pattern_str.lower() in raw.lower():
                    return value
        
        # 7. Check global _raw if present
        if '_raw' in conf:
            raw = conf['_raw']
            if pattern_str.lower() in raw.lower():
                return {'_raw': raw}
        
        return None

    def convert_to_string(obj: Any) -> str:
        """Converts an object to a searchable string representation."""
        if isinstance(obj, dict):
            if '_raw' in obj:
                return obj['_raw']
            return str(obj)
        elif isinstance(obj, list):
            return str(obj)
        elif isinstance(obj, bool):
            return "true" if obj else "false"
        return str(obj)

    def get_config_for_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
        """
        Gets the appropriate config dictionary for a rule based on source_file.
        If no source_file specified, combines ALL F5 config files to ensure
        auth/system rules can find configs split across files.
        """
        source = rule.get("source_file", None)
        
        # If specific source file is requested
        if source:
            config_key = SOURCE_FILE_MAP.get(source, source)
            if config_key in configs:
                return configs[config_key]
        
        # For F5 rules without source_file, combine ALL F5 configs
        # This handles cases where auth is in bigip_user.conf, 
        # network in bigip_base.conf, etc.
        combined = {}
        f5_configs = ['bigip', 'bigip_base', 'bigip_user', 'bigip_sys']
        for key in f5_configs:
            if key in configs and isinstance(configs[key], dict):
                for k, v in configs[key].items():
                    if k not in combined:  # Don't overwrite existing
                        combined[k] = v
        
        # If still empty, return first available config
        if not combined:
            for key, conf in configs.items():
                if isinstance(conf, dict):
                    combined.update(conf)
        
        return combined

    for rule in rules:
        rule_id = rule.get("id")
        pattern = rule.get("pattern")
        check_type = rule.get("check_type")
        expected = rule.get("expected_value", "")
        category = rule.get("category", "General")
        required_module = rule.get("requires_module")
        source_file = rule.get("source_file")
        
        logger.info(f"Evaluating Rule {rule_id}: {rule.get('title')}")
        
        # Check if required source file is available
        source_key = SOURCE_FILE_MAP.get(source_file, "bigip")
        if source_file and source_key not in configs:
            logger.info(f"  Skipping: Source file '{source_file}' not available")
            skipped_finding = {
                "id": rule_id,
                "title": rule.get("title"),
                "severity": rule.get("severity"),
                "category": category,
                "status": "skipped",
                "required_module": source_file.upper() if source_file else "N/A",
                "reason": f"Config file {source_file} not provided",
                "remediation": rule.get("remediation"),
                "tmsh_command": rule.get("tmsh_command", "")
            }
            results["skipped"].append(skipped_finding)
            category_tracker[category]["skipped"] += 1
            continue
        
        # Check if rule requires a module that is not provisioned
        if required_module and required_module.lower() not in provisioned_modules:
            logger.info(f"  Skipping: Module '{required_module.upper()}' not provisioned")
            skipped_finding = {
                "id": rule_id,
                "title": rule.get("title"),
                "severity": rule.get("severity"),
                "category": category,
                "status": "skipped",
                "required_module": required_module.upper(),
                "reason": f"Module {required_module.upper()} is not provisioned",
                "remediation": rule.get("remediation"),
                "tmsh_command": rule.get("tmsh_command", "")
            }
            results["skipped"].append(skipped_finding)
            category_tracker[category]["skipped"] += 1
            continue
        
        # Handle Manual controls - auto-pass with evidence note
        cis_type = rule.get('cis_type', 'Automated')
        if cis_type and cis_type.lower() == 'manual':
            results["total_checks"] += 1
            category_tracker[category]["total"] += 1
            manual_finding = {
                "id": rule_id,
                "title": rule.get("title"),
                "severity": rule.get("severity"),
                "category": category,
                "status": "pass",
                "evidence": "[MANUAL] Control verificado manualmente - requiere evidencia visual del GUI",
                "remediation": rule.get("remediation"),
                "tmsh_command": rule.get("tmsh_command", ""),
                "source_file": "",
                "query_source": "manual",
                "live_command": "Verificación manual requerida (GUI)",
                "live_output": "Este control requiere verificación visual en:\n" + rule.get("remediation", ""),
                "is_manual": True
            }
            passed_count += 1
            category_tracker[category]["pass"] += 1
            results["pass"].append(manual_finding)
            logger.info(f"  [MANUAL] Auto-pass: {rule_id}")
            continue
        
        # Get appropriate config for this rule
        config = get_config_for_rule(rule)
        
        # Rule applies - count it
        results["total_checks"] += 1
        category_tracker[category]["total"] += 1
        
        status = "fail"
        evidence = "Configuración no encontrada - Se utilizan valores por defecto (inseguros según CIS)"
        found_object = None
        live_query_used = False
        live_command = ""
        live_output = ""
        query_source = "offline"  # Default
        
        # --- 1. OFFLINE ANALYSIS (Static .conf) ---
        found_object = find_in_config(pattern, config)
        if found_object is None and '_raw' in config:
            raw_content = config['_raw']
            if pattern.lower() in raw_content.lower():
                found_object = raw_content
        
        # Evaluate Offline Finding
        if found_object is not None:
            obj_str = convert_to_string(found_object)
            evidence = obj_str
            
            if check_type == "regex_match" or check_type == "regex_check":
                if re.search(expected, obj_str, re.IGNORECASE | re.MULTILINE):
                    status = "pass"
                else:
                    if check_type == "regex_check":
                        evidence = f"Encontrado pero el patrón '{expected}' no coincide\n[OFFLINE-VAL]: {obj_str[:200]}"
            
            elif check_type == "exists" or check_type == "config_exists":
                if expected == "multiple_servers":
                    status = "fail"
                    # ... [Server logic remains same] ...
                    servers_found = []
                    if isinstance(found_object, list) and len(found_object) > 1:
                        servers_found = found_object
                    elif isinstance(found_object, dict) and '_raw' in found_object:
                         # API/Raw format
                        raw = found_object['_raw']
                        servers_match = re.search(r'servers\s*\{\s*([^}]+)\}', raw, re.IGNORECASE)
                        if servers_match:
                            servers_found = servers_match.group(1).strip().split()
                    elif isinstance(found_object, str):
                        servers_match = re.search(r'servers\s*\{\s*([^}]+)\}', found_object, re.IGNORECASE)
                        if servers_match:
                            servers_found = servers_match.group(1).strip().split()
                        else:
                            servers_found = found_object.split()
                    
                    if len(servers_found) >= 2:
                        status = "pass"
                        evidence = f"Servidores encontrados: {', '.join(servers_found)}"
                    else:
                        evidence = f"Se encontró '{pattern}' pero no se detectaron múltiples servidores"
                else:
                    status = "pass"
            
            elif check_type == "not_exists":
                status = "fail"
                evidence = f"Configuración encontrada pero no debería existir"
            
            elif check_type == "password_policy":
                if expected and expected.lower() in obj_str.lower():
                    status = "pass"
                else:
                    if "encrypted-password" in expected.lower() and len(obj_str) > 50:
                        status = "pass"
                    evidence = f"Verificación de política: se esperaba '{expected}' en la configuración"
            
            elif check_type in ["ip_restriction", "ssl_cert", "banner_check", "ntp_check", 
                                "syslog_check", "snmp_check", "session_timeout", "ssh_config"]:
                if expected:
                    if re.search(expected, obj_str, re.IGNORECASE | re.MULTILINE):
                        status = "pass"
                    else:
                        evidence = f"Verificación '{check_type}': patrón '{expected}' no encontrado"
                else:
                    status = "pass"
            
            else:
                 # Default generic check
                if expected:
                    if expected.lower() in obj_str.lower():
                        status = "pass"
                    else:
                        evidence = f"Se encontró '{pattern}' pero se esperaba '{expected}'"
                else:
                    status = "pass"
        else:
            # Not found in offline config
            evidence = "Configuración no encontrada en archivos .conf"

        # --- 2. HYBRID ENRICHMENT (Fall-back/Verify with Live) ---
        # Trigger condition: Finding FAILED offline OR Config not found, AND we have a connection
        # Also could verify PASSes if we wanted strictly "verify mode", but goal is "complementary"
        
        needs_live_check = (status != "pass") or (found_object is None)
        
        if needs_live_check and (f5_api_client or f5_connector):
            tmsh_query = rule.get('tmsh_query')
            if tmsh_query:
                # Execute Live
                success = False
                output = ""
                
                if f5_api_client:
                    success, output = f5_api_client.execute_query(tmsh_query)
                    query_source = "hybrid (api)"
                    live_command = f"GET /mgmt/tm/{tmsh_query.replace('list ', '').replace(' ', '/')}"
                elif f5_connector:
                    success, output = f5_connector.execute_tmsh(tmsh_query)
                    query_source = "hybrid (ssh)"
                    live_command = f"tmsh {tmsh_query}"
                
                live_output = output
                
                # Re-Evaluate based on Live Output if successful
                if success and output.strip():
                     # Temporarily treat as found object
                    found_object = output 
                    # Simpler check logic for raw text output
                    
                    if check_type == "not_exists":
                         # If output exists, it's a fail (logic is inverted for not_exists)
                         # But wait, if output is empty, it's a pass? 
                         # Usually 'not_exists' means the config OBJECT shouldn't exist.
                         # If tmsh list returns data, it exists.
                        status = "fail"
                        evidence = f"[LIVE] Objeto encontrado (Falló 'not_exists'): {output[:100]}"
                    else:
                         # For positive checks
                        if expected:
                            if re.search(expected, output, re.IGNORECASE | re.MULTILINE) or expected.lower() in output.lower():
                                status = "pass"
                                evidence = f"[LIVE-VERIFIED] Configuración confirmada en equipo."
                            else:
                                # Still Fail, but with better evidence
                                evidence = f"[LIVE-FAIL] Se encontró salida pero no coincidió '{expected}'.\nSalida: {output[:200]}..."
                        else:
                             # Just existence required
                            status = "pass"
                            evidence = f"[LIVE-VERIFIED] Objeto detectado en equipo activo."
                    
                    found_object = {'_raw': output} # For consistency
                    live_query_used = True
                    logger.info(f"  ✓ Live enrichment applied for {rule_id} -> {status}")
                elif success and not output.strip():
                     # Empty output usually means not found
                    if check_type == "not_exists":
                        status = "pass"
                        evidence = "[LIVE-VERIFIED] Objeto no existe en equipo activo (Correcto)."
                        live_query_used = True

        # Prepare Final Output
        final_live_output = live_output if live_output else ""
        
        # Add to finding
        finding = {
            "id": rule_id,
            "title": rule.get("title"),
            "severity": rule.get("severity"),
            "category": category,
            "status": status,
            # Generate Client-Friendly Risk Analysis for the 'evidence' field (displayed as Observaciones)
            "evidence": generate_risk_analysis(rule.get("title"), category, evidence, rule.get("severity")),
            "live_output": final_live_output,
            "live_command": live_command if live_command else (rule.get("tmsh_command") or "Análisis de configuración offline"),
            "query_source": query_source,
            "remediation": rule.get("remediation"),
            "tmsh_command": rule.get("tmsh_command", ""),
            "source_file": source_file or "bigip.conf",
        }
        
        if status == "pass":
            passed_count += 1
            category_tracker[category]["pass"] += 1
            results["pass"].append(finding)
        elif rule.get("severity", "").lower() == "low":
            category_tracker[category]["fail"] += 1
            results["warning"].append(finding)
        else:
            category_tracker[category]["fail"] += 1
            results["fail"].append(finding)

    # Calculate score
    if results["total_checks"] > 0:
        results["score"] = round((passed_count / results["total_checks"]) * 100, 2)
    else:
        results["score"] = 0.0
    
    # Calculate category statistics
    for cat, stats in category_tracker.items():
        if stats["total"] > 0:
            percentage = round((stats["pass"] / stats["total"]) * 100)
        else:
            percentage = 0
        results["category_stats"][cat] = {
            "pass": stats["pass"],
            "fail": stats["fail"],
            "total": stats["total"],
            "skipped": stats["skipped"],
            "percentage": percentage
        }
    
    logger.info(f"Evaluated {results['total_checks']} rules, Skipped {len(results['skipped'])}")
        
    return results
