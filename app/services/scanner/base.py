"""Base scanner interface."""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from app.models.scan import Scan, ScanResult, ScanType, ScanStatus
from app.models.project import Project, PlatformType


class BaseScanner(ABC):
    """Base class for all scanners."""
    
    def __init__(self, scan_type: ScanType):
        self.scan_type = scan_type
        self.version = "1.0.0"
    
    @abstractmethod
    def scan(self, project: Project, configuration: Optional[Dict[str, Any]] = None) -> List[ScanResult]:
        """
        Perform the security scan.
        
        Args:
            project: The project to scan
            configuration: Scanner-specific configuration
            
        Returns:
            List of scan results
        """
        pass
    
    @abstractmethod
    def supports_platform(self, platform_type: PlatformType) -> bool:
        """Check if scanner supports the given platform."""
        pass
    
    def validate_configuration(self, configuration: Dict[str, Any]) -> bool:
        """Validate scanner configuration."""
        return True
    
    def get_scanner_info(self) -> Dict[str, Any]:
        """Get scanner information."""
        return {
            "type": self.scan_type.value,
            "version": self.version,
            "name": self.__class__.__name__
        }

