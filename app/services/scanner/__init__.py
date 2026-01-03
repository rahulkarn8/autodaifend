"""Scanner module exports."""
from app.services.scanner.base import BaseScanner
from app.services.scanner.static_code_scanner import StaticCodeScanner
from app.services.scanner.automotive_scanner import AutomotiveSecurityScanner
from app.services.scanner.firmware_scanner import FirmwareScanner
from app.services.scanner.ota_scanner import OTASecurityScanner
from app.services.scanner.v2x_scanner import V2XSecurityScanner
from app.services.scanner.crypto_inventory_scanner import CryptoInventoryScanner
from app.services.scanner.runtime_behavioral_scanner import RuntimeBehavioralScanner
from app.services.scanner.automated_tara_scanner import AutomatedTARAScanner
from app.services.scanner.cloud_backend_scanner import CloudBackendScanner
from app.services.scanner.ai_autonomous_scanner import AIAutonomousScanner
from app.services.scanner.detection_adapter import (
    DetectionAdapterFactory,
    normalize_scan_result,
    generate_fingerprint,
    OTADetectorAdapter,
    FirmwareDetectorAdapter,
    CloudConfigDetectorAdapter,
    AIModelDetectorAdapter,
)
from app.services.scanner.semantic_extractor import (
    SemanticThreatDetector,
    StringExtractor,
    EndpointExtractor,
    CryptoExtractor,
)
from app.services.scanner.signal_correlation import SignalCorrelationEngine
from app.services.scanner.enhanced_static_scanner import EnhancedStaticCodeScanner
from app.services.scanner.llm_explanation_enhancer import LLMExplanationEnhancer

__all__ = [
    "BaseScanner",
    "StaticCodeScanner",
    "EnhancedStaticCodeScanner",
    "AutomotiveSecurityScanner",
    "FirmwareScanner",
    "OTASecurityScanner",
    "V2XSecurityScanner",
    "CryptoInventoryScanner",
    "RuntimeBehavioralScanner",
    "AutomatedTARAScanner",
    "CloudBackendScanner",
    "AIAutonomousScanner",
    "DetectionAdapterFactory",
    "normalize_scan_result",
    "generate_fingerprint",
    "OTADetectorAdapter",
    "FirmwareDetectorAdapter",
    "CloudConfigDetectorAdapter",
    "AIModelDetectorAdapter",
    "SemanticThreatDetector",
    "StringExtractor",
    "EndpointExtractor",
    "CryptoExtractor",
    "SignalCorrelationEngine",
    "LLMExplanationEnhancer",
]
