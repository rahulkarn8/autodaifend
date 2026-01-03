"""Core configuration settings."""
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings with environment variable support."""
    
    # Application
    PROJECT_NAME: str = "Auto Daifend"
    VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    API_V1_PREFIX: str = "/api/v1"
    LOG_LEVEL: str = "INFO"
    
    # Database
    DATABASE_URL: str
    REDIS_URL: str = "redis://localhost:6379/0"
    
    # Security
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # Secrets Management
    VAULT_ADDR: Optional[str] = None
    VAULT_TOKEN: Optional[str] = None
    
    # ML/AI
    ML_MODEL_PATH: str = "./models"
    THREAT_MODEL_ENABLED: bool = True
    
    # LLM Configuration
    LLM_PROVIDER: str = "openai"  # openai, anthropic, local
    OPENAI_API_KEY: Optional[str] = None
    ANTHROPIC_API_KEY: Optional[str] = None
    LOCAL_LLM_MODEL: str = "microsoft/CodeBERT-base"
    LLM_ENABLED: bool = True
    
    # Compliance
    COMPLIANCE_RULES_PATH: str = "./compliance/rules"
    
    # Reporting
    REPORT_OUTPUT_PATH: str = "./reports"
    MAX_REPORT_SIZE_MB: int = 100
    
    # Data Storage
    DATA_DIR: str = "./data"  # Base directory for data storage (documents, etc.)
    PROJECTS_DIR: str = "./projects"  # Base directory for cloned/initialized project repositories
    
    # Scanner
    SCANNER_TIMEOUT_SECONDS: int = 3600
    MAX_SCAN_SIZE_MB: int = 500
    SCAN_WORK_DIR: Optional[str] = None  # Directory for scan working files (None = no restriction for local dev)
    
    # Threat Intelligence
    NVD_API_KEY: Optional[str] = None  # Optional NVD API key for higher rate limits
    THREAT_INTELLIGENCE_CACHE_HOURS: int = 1  # Cache duration for threat intelligence data
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()

