"""Automotive Security Scanner for AUTOSAR Adaptive and ROS2.

This scanner implements comprehensive security rules with:
- Rule IDs for traceability
- CWE mapping for vulnerability classification
- ISO 21434 clause references for compliance
- Remediation suggestions for each finding
"""
import os
import re
import json
from typing import List, Dict, Any, Optional
from pathlib import Path
from app.models.scan import ScanResult, ScanType
from app.models.project import Project, PlatformType
from app.services.scanner.base import BaseScanner


class AutomotiveSecurityScanner(BaseScanner):
    """Comprehensive automotive security scanner for AUTOSAR Adaptive and ROS2."""
    
    # AUTOSAR Adaptive Security Rules
    AUTOSAR_ADAPTIVE_RULES = {
        "AUTOSAR-ADAPT-001": {
            "name": "Unsafe memory operations in Adaptive applications",
            "pattern": r"(memcpy|strcpy|sprintf|gets|strcat)\s*\(",
            "severity": "critical",
            "description": "Use of unsafe memory functions can lead to buffer overflows and memory corruption",
            "cwe_id": "CWE-120",
            "cwe_name": "Buffer Copy without Checking Size of Input",
            "iso21434_clause": "6.4.2.1",
            "iso21434_title": "Memory safety requirements",
            "remediation": "Replace unsafe functions with safe alternatives (memcpy_s, strcpy_s, snprintf). Use bounds checking and validate input sizes before copying.",
            "remediation_code": "// Replace: memcpy(dest, src, size)\n// With: memcpy_s(dest, dest_size, src, size)\n// Add: if (size > dest_size) { return ERROR; }",
            "attack_scenario": "An attacker could craft malicious input that exceeds buffer boundaries, leading to memory corruption, code execution, or denial of service.",
            "impact": "Critical: Can lead to remote code execution, vehicle control compromise, or system crash."
        },
        "AUTOSAR-ADAPT-002": {
            "name": "Missing input validation for SOME/IP messages",
            "pattern": r"(someip|SOME/IP).*receive|.*subscribe.*someip",
            "severity": "high",
            "description": "SOME/IP messages must be validated before processing to prevent injection attacks",
            "cwe_id": "CWE-20",
            "cwe_name": "Improper Input Validation",
            "iso21434_clause": "6.4.3.2",
            "iso21434_title": "Input validation requirements",
            "remediation": "Implement comprehensive input validation: check message size, validate data types, verify message integrity, and enforce range checks.",
            "remediation_code": "// Add validation:\nif (message.length > MAX_MESSAGE_SIZE) return ERROR;\nif (!validateMessageFormat(message)) return ERROR;\nif (!verifyMessageIntegrity(message)) return ERROR;",
            "attack_scenario": "An attacker could send malformed or oversized SOME/IP messages to cause buffer overflows, denial of service, or inject malicious code.",
            "impact": "High: Can lead to system instability, unauthorized access, or control manipulation."
        },
        "AUTOSAR-ADAPT-003": {
            "name": "Hardcoded cryptographic keys or credentials",
            "pattern": r"(password|secret|key|token|api_key)\s*=\s*[\"'][^\"']+[\"']|#define\s+(SECRET|KEY|PASSWORD)\s+[\"'][^\"']+[\"']",
            "severity": "critical",
            "description": "Hardcoded credentials pose a critical security risk and violate secure coding practices",
            "cwe_id": "CWE-798",
            "cwe_name": "Use of Hard-coded Credentials",
            "iso21434_clause": "6.4.4.1",
            "iso21434_title": "Cryptographic key management",
            "remediation": "Remove hardcoded credentials. Use secure key storage (HSM, secure element), environment variables, or secure configuration management. Implement key rotation.",
            "remediation_code": "// Remove hardcoded values:\n// BAD: const char* api_key = \"secret123\";\n// GOOD: const char* api_key = getSecureKey(\"api_key\");\n// Use secure storage or key management service",
            "attack_scenario": "An attacker with access to source code or binary can extract hardcoded credentials to gain unauthorized access to vehicle systems or cloud services.",
            "impact": "Critical: Complete system compromise, unauthorized access to vehicle functions, data exfiltration."
        },
        "AUTOSAR-ADAPT-004": {
            "name": "Missing authentication in service communication",
            "pattern": r"(ara::com|service|method).*invoke|.*call.*service",
            "severity": "high",
            "description": "Service invocations must include authentication and authorization checks",
            "cwe_id": "CWE-306",
            "cwe_name": "Missing Authentication for Critical Function",
            "iso21434_clause": "6.4.5.1",
            "iso21434_title": "Authentication and authorization",
            "remediation": "Implement authentication for all service calls. Use mutual TLS, certificate-based authentication, or secure tokens. Verify caller identity and permissions.",
            "remediation_code": "// Add authentication:\nif (!authenticateCaller(caller_id)) return AUTH_ERROR;\nif (!authorizeAction(caller_id, service_name)) return PERMISSION_DENIED;",
            "attack_scenario": "An unauthorized component or attacker could invoke critical services without authentication, leading to unauthorized control or data access.",
            "impact": "High: Unauthorized access to critical functions, potential vehicle control manipulation."
        },
        "AUTOSAR-ADAPT-005": {
            "name": "Unencrypted sensitive data transmission",
            "pattern": r"(send|transmit|publish).*\(.*\)|.*network.*send",
            "severity": "high",
            "description": "Sensitive data must be encrypted before transmission over network",
            "cwe_id": "CWE-319",
            "cwe_name": "Cleartext Transmission of Sensitive Information",
            "iso21434_clause": "6.4.6.1",
            "iso21434_title": "Data protection in transit",
            "remediation": "Encrypt all sensitive data before transmission. Use TLS 1.3, DTLS, or application-level encryption. Never transmit credentials, keys, or personal data in cleartext.",
            "remediation_code": "// Encrypt before sending:\nencrypted_data = encrypt(data, encryption_key);\nsend(encrypted_data);\n// Use TLS for transport layer encryption",
            "attack_scenario": "An attacker on the network could intercept unencrypted data, leading to information disclosure, credential theft, or replay attacks.",
            "impact": "High: Information disclosure, credential compromise, privacy violations."
        },
        "AUTOSAR-ADAPT-006": {
            "name": "Missing secure boot or integrity verification",
            "pattern": r"(boot|startup|init).*\(|main\s*\(",
            "severity": "critical",
            "description": "System must verify integrity during boot to prevent tampering",
            "cwe_id": "CWE-494",
            "cwe_name": "Download of Code Without Integrity Check",
            "iso21434_clause": "6.4.7.1",
            "iso21434_title": "Secure boot and integrity verification",
            "remediation": "Implement secure boot with chain of trust. Verify firmware signatures, check integrity of critical components, and use hardware security modules for root of trust.",
            "remediation_code": "// Add integrity check:\nif (!verifyFirmwareSignature(firmware)) {\n    haltBoot();\n    return BOOT_ERROR;\n}",
            "attack_scenario": "An attacker could replace firmware or critical components with malicious code, leading to persistent compromise of the vehicle system.",
            "impact": "Critical: Complete system compromise, persistent backdoor installation, vehicle control takeover."
        },
        "AUTOSAR-ADAPT-007": {
            "name": "Insufficient logging and monitoring",
            "pattern": r"(log|debug|trace).*\(|printf\s*\(",
            "severity": "medium",
            "description": "Security events must be logged for audit and incident response",
            "cwe_id": "CWE-778",
            "cwe_name": "Insufficient Logging",
            "iso21434_clause": "6.4.8.1",
            "iso21434_title": "Security event logging",
            "remediation": "Implement comprehensive security event logging. Log authentication attempts, authorization failures, critical operations, and security violations. Use secure logging with integrity protection.",
            "remediation_code": "// Add security logging:\nlogSecurityEvent(LOGIN_ATTEMPT, user_id, timestamp, ip_address);\nlogSecurityEvent(AUTHORIZATION_FAILURE, user_id, resource, reason);",
            "attack_scenario": "Without proper logging, security incidents may go undetected, making forensic analysis and incident response impossible.",
            "impact": "Medium: Delayed detection of attacks, inability to investigate security incidents."
        },
        "AUTOSAR-ADAPT-008": {
            "name": "Weak cryptographic algorithms",
            "pattern": r"(MD5|SHA1|DES|RC4|3DES)\s*\(|algorithm.*MD5|algorithm.*SHA1",
            "severity": "high",
            "description": "Weak cryptographic algorithms should be replaced with modern, secure alternatives",
            "cwe_id": "CWE-327",
            "cwe_name": "Use of a Broken or Risky Cryptographic Algorithm",
            "iso21434_clause": "6.4.4.2",
            "iso21434_title": "Cryptographic algorithm selection",
            "remediation": "Replace weak algorithms: MD5/SHA1 → SHA-256 or SHA-3, DES/3DES → AES-256, RC4 → ChaCha20-Poly1305. Use approved cryptographic libraries and verify algorithm strength.",
            "remediation_code": "// Replace:\n// BAD: MD5(data)\n// GOOD: SHA256(data)\n// BAD: DES_encrypt(key, data)\n// GOOD: AES256_encrypt(key, data)",
            "attack_scenario": "Weak cryptographic algorithms can be broken by attackers, leading to data decryption, message forgery, or authentication bypass.",
            "impact": "High: Cryptographic protection can be bypassed, leading to data compromise or authentication failures."
        },
        "AUTOSAR-ADAPT-009": {
            "name": "Missing secure update mechanism",
            "pattern": r"(update|upgrade|install|firmware).*\(|OTA.*update",
            "severity": "critical",
            "description": "OTA updates must include authentication, integrity verification, and rollback capability",
            "cwe_id": "CWE-494",
            "cwe_name": "Download of Code Without Integrity Check",
            "iso21434_clause": "6.4.9.1",
            "iso21434_title": "Secure software update process",
            "remediation": "Implement secure OTA: verify update signatures, check version compatibility, maintain rollback capability, use encrypted channels, and implement staged rollouts.",
            "remediation_code": "// Secure update process:\nif (!verifyUpdateSignature(update_package)) return ERROR;\nif (!checkVersionCompatibility(update_package)) return ERROR;\nif (!backupCurrentVersion()) return ERROR;\ninstallUpdate(update_package);",
            "attack_scenario": "An attacker could provide malicious firmware updates without proper verification, leading to system compromise or vehicle control takeover.",
            "impact": "Critical: Complete system compromise via malicious updates, persistent backdoor installation."
        },
        "AUTOSAR-ADAPT-010": {
            "name": "Insecure error handling exposing sensitive information",
            "pattern": r"catch\s*\(.*\)\s*\{.*(print|log|throw).*message|error.*\(.*message",
            "severity": "medium",
            "description": "Error messages should not expose sensitive information or system internals",
            "cwe_id": "CWE-209",
            "cwe_name": "Generation of Error Message Containing Sensitive Information",
            "iso21434_clause": "6.4.10.1",
            "iso21434_title": "Error handling and information disclosure",
            "remediation": "Sanitize error messages before logging or returning to users. Remove stack traces, file paths, internal IDs, and sensitive data. Use generic error messages for external interfaces.",
            "remediation_code": "// Sanitize errors:\n// BAD: log.error(\"Failed to connect to database: \" + connection_string);\n// GOOD: log.error(\"Database connection failed\");\n// Remove sensitive data from error messages",
            "attack_scenario": "Error messages could leak sensitive information like file paths, internal IDs, or system architecture details that aid attackers.",
            "impact": "Medium: Information disclosure that aids attackers in reconnaissance and exploitation."
        }
    }
    
    # V2X Security Rules
    V2X_RULES = {
        "V2X-001": {
            "name": "Missing V2X Message Authentication",
            "pattern": r"(v2x|bsm|eebl|tim).*message.*(?!.*sign|.*verify|.*authenticate)",
            "severity": "critical",
            "description": "V2X messages must be authenticated using ECDSA signatures to prevent spoofing attacks.",
            "cwe_id": "CWE-306",
            "iso21434_clause": "6.4.4.1",
            "remediation_suggestion": "Implement IEEE 1609.2 security services with ECDSA-256 signatures for all V2X messages (BSM, EEBL, TIM).",
            "remediation_code_example": {
                "original": "send_v2x_message(message);",
                "fixed": "signed_message = sign_v2x_message(message, private_key);\nsend_v2x_message(signed_message);"
            },
            "attack_scenario": "Attacker forges V2X messages without authentication, causing false emergency alerts and traffic accidents.",
            "impact": "Critical: Safety system compromise, traffic accidents, false alerts."
        },
        "V2X-002": {
            "name": "Missing V2X Message Integrity Verification",
            "pattern": r"(v2x|bsm|eebl).*message.*(?!.*hash|.*checksum|.*integrity)",
            "severity": "critical",
            "description": "V2X messages must include integrity checks to detect tampering.",
            "cwe_id": "CWE-345",
            "iso21434_clause": "6.4.5.1",
            "remediation_suggestion": "Implement HMAC-SHA-256 or digital signatures for V2X message integrity verification.",
            "remediation_code_example": {
                "original": "process_v2x_message(message);",
                "fixed": "if (!verify_message_integrity(message, signature)) {\n    reject_message();\n    return;\n}\nprocess_v2x_message(message);"
            },
            "attack_scenario": "Attacker modifies V2X message content without detection, propagating false information.",
            "impact": "Critical: False information propagation, safety system compromise."
        },
        "V2X-003": {
            "name": "Missing V2X Certificate Validation",
            "pattern": r"(certificate|cert|pki).*v2x.*(?!.*validate|.*verify|.*check)",
            "severity": "critical",
            "description": "V2X certificates must be validated to ensure message authenticity.",
            "cwe_id": "CWE-295",
            "iso21434_clause": "6.4.3.1",
            "remediation_suggestion": "Implement certificate chain validation, CRL/OCSP checking, and certificate expiration verification for V2X messages.",
            "remediation_code_example": {
                "original": "verify_v2x_signature(message, cert);",
                "fixed": "if (!validate_certificate_chain(cert) || !check_certificate_revocation(cert)) {\n    reject_message();\n    return;\n}\nverify_v2x_signature(message, cert);"
            },
            "attack_scenario": "Attacker uses compromised or revoked certificate to send authenticated malicious V2X messages.",
            "impact": "Critical: Undetectable message spoofing, system-wide compromise."
        },
        "V2X-004": {
            "name": "Missing V2X Replay Protection",
            "pattern": r"(v2x|bsm).*message.*(?!.*timestamp|.*nonce|.*replay)",
            "severity": "high",
            "description": "V2X messages must include replay protection to prevent old messages from being reused.",
            "cwe_id": "CWE-294",
            "iso21434_clause": "6.4.5.1",
            "remediation_suggestion": "Implement timestamp validation and nonce checking to prevent replay attacks. Maintain replay window (e.g., 5 seconds).",
            "remediation_code_example": {
                "original": "process_v2x_message(message);",
                "fixed": "if (is_replay_message(message, timestamp, nonce)) {\n    reject_message();\n    return;\n}\nprocess_v2x_message(message);"
            },
            "attack_scenario": "Attacker replays legitimate V2X messages out of context, causing confusion and false alerts.",
            "impact": "High: False traffic alerts, outdated information, system confusion."
        },
        "V2X-005": {
            "name": "Weak V2X Encryption",
            "pattern": r"(v2x|bsm).*encrypt.*(?!.*ecies|.*aes-256|.*tls)",
            "severity": "high",
            "description": "V2X messages must use strong encryption (ECIES, AES-256) for sensitive data.",
            "cwe_id": "CWE-327",
            "iso21434_clause": "6.4.5.1",
            "remediation_suggestion": "Use ECIES (Elliptic Curve Integrated Encryption Scheme) or AES-256-GCM for V2X message encryption.",
            "remediation_code_example": {
                "original": "encrypt_v2x_data(data, weak_key);",
                "fixed": "encrypted_data = ecies_encrypt(data, recipient_public_key);"
            },
            "attack_scenario": "Attacker intercepts and decrypts V2X messages using weak encryption, extracting sensitive information.",
            "impact": "High: Privacy violation, information disclosure, location tracking."
        }
    }
    
    # OTA Security Rules
    OTA_RULES = {
        "OTA-001": {
            "name": "Missing OTA Update Authentication",
            "pattern": r"(ota|update|firmware).*update.*(?!.*sign|.*verify|.*authenticate)",
            "severity": "critical",
            "description": "OTA updates must be cryptographically signed and verified before installation.",
            "cwe_id": "CWE-306",
            "iso21434_clause": "6.4.8.1",
            "remediation_suggestion": "Implement ECDSA-256 or RSA-2048 signature verification for all OTA update packages. Validate signature before installation.",
            "remediation_code_example": {
                "original": "install_ota_update(update_package);",
                "fixed": "if (!verify_update_signature(update_package, public_key)) {\n    reject_update();\n    return;\n}\ninstall_ota_update(update_package);"
            },
            "attack_scenario": "Attacker installs malicious firmware update without authentication, gaining complete vehicle control.",
            "impact": "Critical: Complete vehicle compromise, backdoor installation, persistent access."
        },
        "OTA-002": {
            "name": "Missing OTA Update Integrity Verification",
            "pattern": r"(ota|update|firmware).*update.*(?!.*hash|.*checksum|.*integrity)",
            "severity": "critical",
            "description": "OTA updates must include integrity checks (SHA-256/512) to detect tampering.",
            "cwe_id": "CWE-345",
            "iso21434_clause": "6.4.8.1",
            "remediation_suggestion": "Implement SHA-256/512 hash verification for OTA update packages. Verify hash before installation.",
            "remediation_code_example": {
                "original": "install_ota_update(update_package);",
                "fixed": "expected_hash = get_update_hash(update_package);\nif (calculate_hash(update_package) != expected_hash) {\n    reject_update();\n    return;\n}\ninstall_ota_update(update_package);"
            },
            "attack_scenario": "Attacker modifies OTA update package without detection, injecting malicious code.",
            "impact": "Critical: Modified firmware installation, malware injection, system compromise."
        },
        "OTA-003": {
            "name": "Missing OTA Update Rollback Protection",
            "pattern": r"(rollback|downgrade|version).*ota.*(?!.*check|.*prevent|.*validate)",
            "severity": "high",
            "description": "OTA system must prevent rollback to vulnerable firmware versions.",
            "cwe_id": "CWE-494",
            "iso21434_clause": "6.4.8.1",
            "remediation_suggestion": "Implement version checking to prevent installation of older firmware versions. Maintain minimum secure version policy.",
            "remediation_code_example": {
                "original": "install_ota_update(update_package);",
                "fixed": "if (update_package.version < get_minimum_secure_version()) {\n    reject_update(\"Rollback not allowed\");\n    return;\n}\ninstall_ota_update(update_package);"
            },
            "attack_scenario": "Attacker forces rollback to vulnerable firmware version, reintroducing known security flaws.",
            "impact": "High: Reintroduction of critical vulnerabilities, security regression."
        },
        "OTA-004": {
            "name": "Unencrypted OTA Update Channel",
            "pattern": r"(ota|update).*channel.*(?!.*tls|.*ssl|.*encrypt)",
            "severity": "high",
            "description": "OTA update transmission must use encrypted channels (TLS 1.3) to prevent interception.",
            "cwe_id": "CWE-319",
            "iso21434_clause": "6.4.5.1",
            "remediation_suggestion": "Use TLS 1.3 for all OTA update communication. Encrypt firmware packages during transmission.",
            "remediation_code_example": {
                "original": "download_ota_update(url);",
                "fixed": "tls_connection = establish_tls13_connection(url);\ndownload_ota_update(tls_connection);"
            },
            "attack_scenario": "Attacker intercepts OTA update traffic to extract firmware, keys, or inject malicious updates.",
            "impact": "High: Firmware reverse engineering, key extraction, MITM attacks."
        },
        "OTA-005": {
            "name": "Hardcoded OTA Update Keys",
            "pattern": r"(ota|update).*key.*(=|\"|').*(?!.*secure|.*vault|.*hsm)",
            "severity": "critical",
            "description": "OTA update signing keys must not be hardcoded. Use secure key storage (HSM).",
            "cwe_id": "CWE-798",
            "iso21434_clause": "6.4.3.1",
            "remediation_suggestion": "Store OTA signing keys in Hardware Security Module (HSM) or secure element. Never hardcode keys.",
            "remediation_code_example": {
                "original": "const char* ota_key = \"hardcoded_key_12345\";",
                "fixed": "ota_key = hsm_get_signing_key(\"ota_update_key\");"
            },
            "attack_scenario": "Attacker extracts hardcoded OTA keys to sign malicious firmware updates.",
            "impact": "Critical: Undetectable malicious updates, complete OTA system compromise."
        }
    }
    
    # ROS2 Security Rules
    ROS2_RULES = {
        "ROS2-001": {
            "name": "Unvalidated topic subscriptions",
            "pattern": r"create_subscription|Subscriber.*\(|subscribe\s*\(",
            "severity": "high",
            "description": "Topic subscriptions must validate message integrity and authenticity",
            "cwe_id": "CWE-345",
            "cwe_name": "Insufficient Verification of Data Authenticity",
            "iso21434_clause": "6.4.3.2",
            "iso21434_title": "Input validation requirements",
            "remediation": "Implement message validation: verify message signatures, check message size limits, validate data types and ranges, and implement rate limiting.",
            "remediation_code": "// Add validation:\nsubscription = create_subscription(\n    msg_type,\n    topic_name,\n    callback_with_validation,  // Validate in callback\n    qos_profile\n);\n// In callback:\nif (!validateMessage(msg)) return;\nif (msg.size > MAX_SIZE) return;",
            "attack_scenario": "An attacker could publish malicious messages to topics, causing buffer overflows, denial of service, or injection attacks in subscribing nodes.",
            "impact": "High: System instability, unauthorized control, or denial of service attacks."
        },
        "ROS2-002": {
            "name": "Missing access control for services",
            "pattern": r"create_service|Service.*\(|service.*callback",
            "severity": "high",
            "description": "Services must implement access control to prevent unauthorized access",
            "cwe_id": "CWE-284",
            "cwe_name": "Improper Access Control",
            "iso21434_clause": "6.4.5.1",
            "iso21434_title": "Authentication and authorization",
            "remediation": "Implement service-level access control: authenticate callers, verify permissions, use DDS security plugins, and implement role-based access control.",
            "remediation_code": "// Add access control:\nservice = create_service(\n    srv_type,\n    service_name,\n    authenticated_callback  // Check permissions\n);\n// In callback:\nif (!authenticateClient(client_id)) return;\nif (!authorizeAction(client_id, service_name)) return;",
            "attack_scenario": "Unauthorized nodes could invoke critical services, leading to unauthorized control, data access, or system manipulation.",
            "impact": "High: Unauthorized access to critical functions, potential vehicle control manipulation."
        },
        "ROS2-003": {
            "name": "Unencrypted DDS communication",
            "pattern": r"rmw_|DDS.*create|DomainParticipant",
            "severity": "high",
            "description": "DDS communication should use encryption and authentication",
            "cwe_id": "CWE-319",
            "cwe_name": "Cleartext Transmission of Sensitive Information",
            "iso21434_clause": "6.4.6.1",
            "iso21434_title": "Data protection in transit",
            "remediation": "Enable DDS Security plugins: use DDS Security (DDS-Security specification), enable encryption, implement authentication, and configure secure endpoints.",
            "remediation_code": "// Enable DDS Security:\n// Set environment: RMW_IMPLEMENTATION=rmw_fastrtps_cpp\n// Configure security:\nparticipant_qos.property(\"dds.sec.auth.plugin\", \"builtin.PKI\");\nparticipant_qos.property(\"dds.sec.crypto.plugin\", \"builtin.AES-GCM-GMAC\");",
            "attack_scenario": "An attacker on the network could intercept DDS messages, leading to information disclosure, message injection, or replay attacks.",
            "impact": "High: Information disclosure, message tampering, unauthorized access to vehicle data."
        },
        "ROS2-004": {
            "name": "Insecure parameter handling",
            "pattern": r"declare_parameter|get_parameter|set_parameter",
            "severity": "medium",
            "description": "Parameters must be validated and access-controlled",
            "cwe_id": "CWE-20",
            "cwe_name": "Improper Input Validation",
            "iso21434_clause": "6.4.3.2",
            "iso21434_title": "Input validation requirements",
            "remediation": "Validate all parameters: check parameter types, enforce value ranges, validate against schemas, and implement parameter access control.",
            "remediation_code": "// Validate parameters:\nparam = declare_parameter(\"param_name\", default_value);\nif (!validateParameterType(param)) return ERROR;\nif (!validateParameterRange(param)) return ERROR;\nif (!authorizeParameterAccess(caller_id, param)) return ERROR;",
            "attack_scenario": "An attacker could set malicious parameter values, causing system misconfiguration, denial of service, or injection attacks.",
            "impact": "Medium: System misconfiguration, potential security bypass, or denial of service."
        },
        "ROS2-005": {
            "name": "Missing node namespace isolation",
            "pattern": r"Node\(|create_node|init\s*\(",
            "severity": "medium",
            "description": "Nodes should use namespaces for isolation and access control",
            "cwe_id": "CWE-284",
            "cwe_name": "Improper Access Control",
            "iso21434_clause": "6.4.5.2",
            "iso21434_title": "Resource isolation",
            "remediation": "Implement namespace isolation: use hierarchical namespaces, enforce namespace-based access control, and prevent cross-namespace access.",
            "remediation_code": "// Use namespaces:\nnode = create_node(\"node_name\", namespace=\"/secure/namespace\");\n// Enforce namespace isolation in DDS security configuration",
            "attack_scenario": "Without namespace isolation, nodes could access resources from other namespaces, leading to unauthorized access or interference.",
            "impact": "Medium: Unauthorized access to resources, potential interference between system components."
        },
        "ROS2-006": {
            "name": "Insecure launch file configuration",
            "pattern": r"\.launch\.py|\.launch\.xml|launch\s*\(|LaunchDescription",
            "severity": "medium",
            "description": "Launch files must use secure configurations and avoid hardcoded credentials",
            "cwe_id": "CWE-798",
            "cwe_name": "Use of Hard-coded Credentials",
            "iso21434_clause": "6.4.4.1",
            "iso21434_title": "Cryptographic key management",
            "remediation": "Secure launch files: remove hardcoded credentials, use environment variables or secure parameter files, validate configurations, and restrict file permissions.",
            "remediation_code": "# Secure launch file:\n# BAD: password=\"hardcoded123\"\n# GOOD: password=os.environ.get('SECURE_PASSWORD')\n# Use parameter files with restricted permissions",
            "attack_scenario": "Launch files with hardcoded credentials or insecure configurations could be exploited to gain unauthorized access.",
            "impact": "Medium: Credential exposure, unauthorized access to system resources."
        },
        "ROS2-007": {
            "name": "Missing QoS policy security",
            "pattern": r"QoSProfile|qos_profile|ReliabilityPolicy|DurabilityPolicy",
            "severity": "low",
            "description": "QoS policies should be configured securely to prevent resource exhaustion",
            "cwe_id": "CWE-400",
            "cwe_name": "Uncontrolled Resource Consumption",
            "iso21434_clause": "6.4.11.1",
            "iso21434_title": "Resource management",
            "remediation": "Configure secure QoS: set appropriate depth limits, use BEST_EFFORT for non-critical data, implement rate limiting, and monitor resource usage.",
            "remediation_code": "// Secure QoS:\nqos_profile.depth = 10;  // Limit queue depth\nqos_profile.reliability = ReliabilityPolicy::BEST_EFFORT;  // For non-critical\nqos_profile.durability = DurabilityPolicy::VOLATILE;  // Avoid persistent storage",
            "attack_scenario": "Malicious nodes could flood topics with messages, causing resource exhaustion and denial of service.",
            "impact": "Low: Potential denial of service, resource exhaustion."
        },
        "ROS2-008": {
            "name": "Insecure file system access",
            "pattern": r"(open|read|write|fopen|fread|fwrite)\s*\(.*file|Path\s*\(.*\)",
            "severity": "medium",
            "description": "File system operations must validate paths and restrict access",
            "cwe_id": "CWE-22",
            "cwe_name": "Improper Limitation of a Pathname to a Restricted Directory",
            "iso21434_clause": "6.4.12.1",
            "iso21434_title": "File system security",
            "remediation": "Validate file paths: prevent directory traversal, restrict to allowed directories, validate file extensions, and use secure file permissions.",
            "remediation_code": "// Secure file access:\nif (path.contains(\"..\")) return ERROR;  // Prevent traversal\nif (!path.startsWith(ALLOWED_DIRECTORY)) return ERROR;\nif (!validateFileExtension(path)) return ERROR;",
            "attack_scenario": "An attacker could use path traversal to access unauthorized files, leading to information disclosure or file manipulation.",
            "impact": "Medium: Unauthorized file access, information disclosure, potential system compromise."
        }
    }
    
    def __init__(self):
        super().__init__(ScanType.STATIC_CODE)
        self.version = "2.0.0"
        self.supported_extensions = {
            '.cpp', '.c', '.h', '.hpp',  # C/C++
            '.py', '.pyx',  # Python
            '.xml', '.json', '.yaml', '.yml',  # Configuration
            '.cmake', '.launch.py', '.launch.xml'  # Build/Launch files
        }
    
    def supports_platform(self, platform_type: PlatformType) -> bool:
        """Check if scanner supports the platform."""
        return platform_type in [
            PlatformType.AUTOSAR_ADAPTIVE,
            PlatformType.ROS2
        ]
    
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        """Perform comprehensive automotive security scan."""
        if configuration is None:
            configuration = {}
        
        source_path = configuration.get("source_path", "./")
        if not os.path.exists(source_path):
            return []
        
        results = []
        
        # Select rules based on platform
        rules = {}
        if project.platform_type == PlatformType.AUTOSAR_ADAPTIVE:
            rules = {**self.AUTOSAR_ADAPTIVE_RULES, **self.V2X_RULES, **self.OTA_RULES}
        elif project.platform_type == PlatformType.ROS2:
            rules = {**self.ROS2_RULES, **self.V2X_RULES, **self.OTA_RULES}
        elif project.platform_type == PlatformType.MIXED:
            # Support all platforms
            rules = {**self.AUTOSAR_ADAPTIVE_RULES, **self.ROS2_RULES, **self.V2X_RULES, **self.OTA_RULES}
        elif project.platform_type == PlatformType.V2X:
            rules = self.V2X_RULES.copy()
        elif project.platform_type == PlatformType.OTA:
            rules = self.OTA_RULES.copy()
        else:
            # Default: include all rules
            rules = {**self.AUTOSAR_ADAPTIVE_RULES, **self.ROS2_RULES, **self.V2X_RULES, **self.OTA_RULES}
        
        # Perform pattern-based scanning
        results.extend(self._pattern_scan(source_path, project, rules))
        
        return results
    
    def _pattern_scan(
        self, 
        source_path: str, 
        project: Project, 
        rules: Dict[str, Dict[str, Any]]
    ) -> List[ScanResult]:
        """Scan using pattern matching rules with comprehensive metadata."""
        results = []
        
        for root, dirs, files in os.walk(source_path):
            # Skip common directories
            skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'build', 'install', 'log'}
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            
            for file in files:
                file_path = Path(root) / file
                if file_path.suffix not in self.supported_extensions:
                    continue
                
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        for line_num, line in enumerate(lines, 1):
                            for rule_id, rule in rules.items():
                                if re.search(rule["pattern"], line, re.IGNORECASE):
                                    # Create comprehensive scan result
                                    result = ScanResult(
                                        rule_id=rule_id,
                                        rule_name=rule["name"],
                                        severity=rule["severity"],
                                        file_path=str(file_path.relative_to(source_path)),
                                        line_number=str(line_num),
                                        message=rule["description"],
                                        raw_data={
                                            "line": line.strip(),
                                            "pattern": rule["pattern"],
                                            "cwe_id": rule.get("cwe_id"),
                                            "cwe_name": rule.get("cwe_name"),
                                            "iso21434_clause": rule.get("iso21434_clause"),
                                            "iso21434_title": rule.get("iso21434_title"),
                                            "remediation": rule.get("remediation"),
                                            "remediation_code": rule.get("remediation_code"),
                                            "attack_scenario": rule.get("attack_scenario"),
                                            "impact": rule.get("impact")
                                        },
                                        scan_metadata={
                                            "platform": project.platform_type.value,
                                            "scanner": "AutomotiveSecurityScanner",
                                            "scanner_version": self.version,
                                            "rule_id": rule_id,
                                            "cwe_id": rule.get("cwe_id"),
                                            "iso21434_clause": rule.get("iso21434_clause")
                                        }
                                    )
                                    results.append(result)
                except Exception as e:
                    # Log error but continue
                    continue
        
        return results
    
    def get_rule_summary(self) -> Dict[str, Any]:
        """Get summary of all security rules."""
        return {
            "autosar_adaptive_rules": len(self.AUTOSAR_ADAPTIVE_RULES),
            "ros2_rules": len(self.ROS2_RULES),
            "v2x_rules": len(self.V2X_RULES),
            "ota_rules": len(self.OTA_RULES),
            "total_rules": len(self.AUTOSAR_ADAPTIVE_RULES) + len(self.ROS2_RULES) + len(self.V2X_RULES) + len(self.OTA_RULES),
            "rules": {
                **self.AUTOSAR_ADAPTIVE_RULES,
                **self.ROS2_RULES,
                **self.V2X_RULES,
                **self.OTA_RULES
            }
        }

