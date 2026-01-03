"""Document management endpoints."""
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from typing import List, Optional
from uuid import UUID
from pathlib import Path
import hashlib
import os
import shutil
from pydantic import BaseModel
from app.core.database import get_db
from app.core.security import get_current_user, require_role
from app.core.config import settings
from app.models.document import Document, DocumentType, DocumentStatus
from app.models.project import Project
from app.models.compliance import ComplianceStandard
from app.models.user import UserRole
from datetime import datetime

router = APIRouter()

# Document storage directory (lazy initialization)
def get_documents_dir() -> Path:
    """Get documents directory, creating it if needed."""
    from app.core.config import settings
    docs_dir = Path(settings.DATA_DIR) / "documents"
    docs_dir.mkdir(parents=True, exist_ok=True)
    return docs_dir


class DocumentResponse(BaseModel):
    """Document response model."""
    id: str
    title: str
    description: Optional[str]
    document_type: str
    status: str
    file_name: str
    file_size: Optional[str]
    mime_type: Optional[str]
    project_id: Optional[str]
    standard: Optional[str]
    clause_id: Optional[str]
    clause_title: Optional[str]
    version: str
    tags: Optional[List[str]]
    uploaded_by: Optional[str]
    is_public: bool
    created_at: str
    updated_at: str

    class Config:
        from_attributes = True


class DocumentCreate(BaseModel):
    """Document creation model."""
    title: str
    description: Optional[str] = None
    document_type: DocumentType
    project_id: Optional[UUID] = None
    standard: Optional[ComplianceStandard] = None
    clause_id: Optional[str] = None
    clause_title: Optional[str] = None
    version: Optional[str] = "1.0"
    tags: Optional[List[str]] = None
    is_public: bool = False


class DocumentUpdate(BaseModel):
    """Document update model."""
    title: Optional[str] = None
    description: Optional[str] = None
    document_type: Optional[DocumentType] = None
    status: Optional[DocumentStatus] = None
    standard: Optional[ComplianceStandard] = None
    clause_id: Optional[str] = None
    clause_title: Optional[str] = None
    version: Optional[str] = None
    tags: Optional[List[str]] = None
    is_public: Optional[bool] = None


def calculate_file_hash(file_path: str) -> str:
    """Calculate SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


@router.post("", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    title: str = Form(...),
    description: Optional[str] = Form(None),
    document_type: DocumentType = Form(...),
    project_id: Optional[str] = Form(None),
    standard: Optional[str] = Form(None),
    clause_id: Optional[str] = Form(None),
    clause_title: Optional[str] = Form(None),
    version: str = Form("1.0"),
    tags: Optional[str] = Form(None),  # JSON string
    is_public: bool = Form(False),
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.COMPLIANCE_OFFICER.value, UserRole.AUDITOR.value]))
):
    """Upload a new document."""
    # Validate project if provided
    project = None
    if project_id:
        project = db.query(Project).filter(Project.id == UUID(project_id)).first()
        if not project:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Project not found"
            )
    
    # Validate standard if provided
    compliance_standard = None
    if standard:
        try:
            compliance_standard = ComplianceStandard(standard)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid standard: {standard}"
            )
    
    # Parse tags
    tag_list = []
    if tags:
        import json
        try:
            tag_list = json.loads(tags) if isinstance(tags, str) else tags
        except:
            tag_list = [tags] if isinstance(tags, str) else []
    
    # Create storage directory structure
    DOCUMENTS_DIR = get_documents_dir()
    if project_id:
        project_dir = DOCUMENTS_DIR / str(project_id)
    else:
        project_dir = DOCUMENTS_DIR / "general"
    project_dir.mkdir(parents=True, exist_ok=True)
    
    # Generate unique filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_extension = Path(file.filename).suffix
    safe_filename = f"{timestamp}_{file.filename}"
    file_path = project_dir / safe_filename
    
    # Save file
    try:
        with open(file_path, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        # Calculate file hash
        file_hash = calculate_file_hash(str(file_path))
        file_size = os.path.getsize(file_path)
        
        # Get MIME type
        mime_type = file.content_type or "application/octet-stream"
        
        # Create document record
        document = Document(
            title=title,
            description=description,
            document_type=document_type,
            status=DocumentStatus.DRAFT,
            file_name=file.filename,
            file_path=str(file_path),
            file_size=str(file_size),
            mime_type=mime_type,
            file_hash=file_hash,
            project_id=UUID(project_id) if project_id else None,
            standard=compliance_standard,
            clause_id=clause_id,
            clause_title=clause_title,
            version=version,
            tags=tag_list,
            is_public=is_public,
            uploaded_by=current_user["username"]
        )
        
        db.add(document)
        db.commit()
        db.refresh(document)
        
        return DocumentResponse(
            id=str(document.id),
            title=document.title,
            description=document.description,
            document_type=document.document_type.value,
            status=document.status.value,
            file_name=document.file_name,
            file_size=document.file_size,
            mime_type=document.mime_type,
            project_id=str(document.project_id) if document.project_id else None,
            standard=document.standard.value if document.standard else None,
            clause_id=document.clause_id,
            clause_title=document.clause_title,
            version=document.version,
            tags=document.tags,
            uploaded_by=document.uploaded_by,
            is_public=document.is_public,
            created_at=document.created_at.isoformat() if hasattr(document.created_at, 'isoformat') else str(document.created_at),
            updated_at=document.updated_at.isoformat() if hasattr(document.updated_at, 'isoformat') else str(document.updated_at),
        )
    except Exception as e:
        # Clean up file if database save fails
        if file_path.exists():
            file_path.unlink()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to upload document: {str(e)}"
        )


@router.get("", response_model=List[DocumentResponse])
async def list_documents(
    project_id: Optional[UUID] = None,
    standard: Optional[ComplianceStandard] = None,
    document_type: Optional[DocumentType] = None,
    status: Optional[DocumentStatus] = None,
    clause_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """List documents with optional filters."""
    query = db.query(Document)
    
    # Apply filters
    if project_id:
        query = query.filter(Document.project_id == project_id)
    if standard:
        query = query.filter(Document.standard == standard)
    if document_type:
        query = query.filter(Document.document_type == document_type)
    if status:
        query = query.filter(Document.status == status)
    if clause_id:
        query = query.filter(Document.clause_id == clause_id)
    
    # Filter by public access or user's project access
    user_roles = current_user.get("roles", [])
    if UserRole.ADMIN.value not in user_roles:
        # Non-admins can only see public documents or documents in their accessible projects
        # For now, show all documents (can be enhanced with project-level permissions)
        pass
    
    documents = query.order_by(Document.created_at.desc()).offset(skip).limit(limit).all()
    
    return [
        DocumentResponse(
            id=str(doc.id),
            title=doc.title,
            description=doc.description,
            document_type=doc.document_type.value,
            status=doc.status.value,
            file_name=doc.file_name,
            file_size=doc.file_size,
            mime_type=doc.mime_type,
            project_id=str(doc.project_id) if doc.project_id else None,
            standard=doc.standard.value if doc.standard else None,
            clause_id=doc.clause_id,
            clause_title=doc.clause_title,
            version=doc.version,
            tags=doc.tags,
            uploaded_by=doc.uploaded_by,
            is_public=doc.is_public,
            created_at=doc.created_at.isoformat() if hasattr(doc.created_at, 'isoformat') else str(doc.created_at),
            updated_at=doc.updated_at.isoformat() if hasattr(doc.updated_at, 'isoformat') else str(doc.updated_at),
        )
        for doc in documents
    ]


@router.get("/{document_id}", response_model=DocumentResponse)
async def get_document(
    document_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get document details."""
    document = db.query(Document).filter(Document.id == document_id).first()
    if not document:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found"
        )
    
    return DocumentResponse(
        id=str(document.id),
        title=document.title,
        description=document.description,
        document_type=document.document_type.value,
        status=document.status.value,
        file_name=document.file_name,
        file_size=document.file_size,
        mime_type=document.mime_type,
        project_id=str(document.project_id) if document.project_id else None,
        standard=document.standard.value if document.standard else None,
        clause_id=document.clause_id,
        clause_title=document.clause_title,
        version=document.version,
        tags=document.tags,
        uploaded_by=document.uploaded_by,
        is_public=document.is_public,
        created_at=document.created_at.isoformat() if hasattr(document.created_at, 'isoformat') else str(document.created_at),
        updated_at=document.updated_at.isoformat() if hasattr(document.updated_at, 'isoformat') else str(document.updated_at),
    )


@router.get("/{document_id}/download")
async def download_document(
    document_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Download a document file."""
    document = db.query(Document).filter(Document.id == document_id).first()
    if not document:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found"
        )
    
    file_path = Path(document.file_path)
    if not file_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document file not found on disk"
        )
    
    return FileResponse(
        path=str(file_path),
        filename=document.file_name,
        media_type=document.mime_type or "application/octet-stream"
    )


@router.put("/{document_id}", response_model=DocumentResponse)
async def update_document(
    document_id: UUID,
    document_data: DocumentUpdate,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.COMPLIANCE_OFFICER.value]))
):
    """Update document metadata."""
    document = db.query(Document).filter(Document.id == document_id).first()
    if not document:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found"
        )
    
    # Update fields
    if document_data.title is not None:
        document.title = document_data.title
    if document_data.description is not None:
        document.description = document_data.description
    if document_data.document_type is not None:
        document.document_type = document_data.document_type
    if document_data.status is not None:
        document.status = document_data.status
    if document_data.standard is not None:
        document.standard = document_data.standard
    if document_data.clause_id is not None:
        document.clause_id = document_data.clause_id
    if document_data.clause_title is not None:
        document.clause_title = document_data.clause_title
    if document_data.version is not None:
        document.version = document_data.version
    if document_data.tags is not None:
        document.tags = document_data.tags
    if document_data.is_public is not None:
        document.is_public = document_data.is_public
    
    db.commit()
    db.refresh(document)
    
    return DocumentResponse(
        id=str(document.id),
        title=document.title,
        description=document.description,
        document_type=document.document_type.value,
        status=document.status.value,
        file_name=document.file_name,
        file_size=document.file_size,
        mime_type=document.mime_type,
        project_id=str(document.project_id) if document.project_id else None,
        standard=document.standard.value if document.standard else None,
        clause_id=document.clause_id,
        clause_title=document.clause_title,
        version=document.version,
        tags=document.tags,
        uploaded_by=document.uploaded_by,
        is_public=document.is_public,
        created_at=document.created_at.isoformat() if hasattr(document.created_at, 'isoformat') else str(document.created_at),
        updated_at=document.updated_at.isoformat() if hasattr(document.updated_at, 'isoformat') else str(document.updated_at),
    )


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_document(
    document_id: UUID,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_role([UserRole.ADMIN.value, UserRole.SECURITY_ANALYST.value, UserRole.COMPLIANCE_OFFICER.value]))
):
    """Delete a document and its file."""
    document = db.query(Document).filter(Document.id == document_id).first()
    if not document:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found"
        )
    
    # Delete file
    file_path = Path(document.file_path)
    if file_path.exists():
        try:
            file_path.unlink()
        except Exception as e:
            print(f"Warning: Failed to delete file {file_path}: {e}")
    
    # Delete database record
    db.delete(document)
    db.commit()
    
    return None


@router.get("/standards/{standard}/clauses/{clause_id}", response_model=List[DocumentResponse])
async def get_documents_by_clause(
    standard: ComplianceStandard,
    clause_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user)
):
    """Get all documents for a specific compliance clause."""
    documents = db.query(Document).filter(
        Document.standard == standard,
        Document.clause_id == clause_id
    ).all()
    
    return [
        DocumentResponse(
            id=str(doc.id),
            title=doc.title,
            description=doc.description,
            document_type=doc.document_type.value,
            status=doc.status.value,
            file_name=doc.file_name,
            file_size=doc.file_size,
            mime_type=doc.mime_type,
            project_id=str(doc.project_id) if doc.project_id else None,
            standard=doc.standard.value if doc.standard else None,
            clause_id=doc.clause_id,
            clause_title=doc.clause_title,
            version=doc.version,
            tags=doc.tags,
            uploaded_by=doc.uploaded_by,
            is_public=doc.is_public,
            created_at=doc.created_at.isoformat() if hasattr(doc.created_at, 'isoformat') else str(doc.created_at),
            updated_at=doc.updated_at.isoformat() if hasattr(doc.updated_at, 'isoformat') else str(doc.updated_at),
        )
        for doc in documents
    ]

