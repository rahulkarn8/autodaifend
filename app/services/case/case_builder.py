"""Cybersecurity Case Builder - Main orchestration service."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.case import Case, CaseStatus, WorkProductType, CaseArgument
from app.models.project import Project
from app.services.case.argumentation_engine import ArgumentationEngine
from app.services.case.supplier_stitcher import SupplierStitcher
from app.services.compliance.evidence_tracker import EvidenceTracker


class CaseBuilder:
    """
    Main case builder service.
    
    Orchestrates:
    - Case creation
    - Argumentation building
    - Evidence linking
    - Multi-supplier stitching
    - Case export
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.argumentation_engine = ArgumentationEngine(db)
        self.supplier_stitcher = SupplierStitcher(db)
        self.evidence_tracker = EvidenceTracker(db)
    
    def create_case(
        self,
        project: Project,
        title: str,
        description: str,
        case_type: str = "compliance_audit",
        target_standard: Optional[str] = None,
        target_clause: Optional[str] = None,
        case_scope: Optional[str] = None,
        created_by: Optional[str] = None
    ) -> Case:
        """Create a new cybersecurity case."""
        
        case = Case(
            project_id=project.id,
            title=title,
            description=description,
            case_type=case_type,
            status=CaseStatus.DRAFT,
            target_standard=target_standard,
            target_clause=target_clause,
            case_scope=case_scope,
            created_by=created_by,
            case_metadata={
                "created_at": datetime.utcnow().isoformat(),
                "project_name": project.name
            }
        )
        
        self.db.add(case)
        self.db.commit()
        self.db.refresh(case)
        
        return case
    
    def build_case_from_compliance(
        self,
        project: Project,
        case_title: str,
        standard: str,
        clause_id: Optional[str] = None
    ) -> Case:
        """Build a case from compliance evidence."""
        
        # Create case
        case = self.create_case(
            project,
            case_title,
            f"Cybersecurity case for {standard} compliance",
            case_type="compliance_audit",
            target_standard=standard,
            target_clause=clause_id
        )
        
        # Collect evidence for the clause
        from app.models.compliance import ComplianceStandard
        from app.models.vulnerability import Vulnerability
        from app.models.scan import Scan
        from app.models.remediation import Remediation
        
        standard_enum = ComplianceStandard(standard) if standard else None
        
        # Get relevant work products
        vulnerabilities = self.db.query(Vulnerability).filter(
            Vulnerability.project_id == project.id
        ).all()
        
        scans = self.db.query(Scan).filter(
            Scan.project_id == project.id
        ).all()
        
        remediations = self.db.query(Remediation).filter(
            Remediation.vulnerability_id.in_([v.id for v in vulnerabilities])
        ).all()
        
        # Build root claim
        root_claim = f"Project {project.name} complies with {standard}"
        if clause_id:
            root_claim += f" clause {clause_id}"
        
        # Prepare evidence sources
        evidence_sources = []
        
        # Add vulnerability evidence
        for vuln in vulnerabilities:
            if clause_id:
                # Check if vulnerability maps to this clause
                from app.services.compliance.clause_mapper import ClauseMapper
                mapper = ClauseMapper()
                mapped_clauses = mapper.map_vulnerability_to_clauses(vuln, standard_enum)
                if any(c.get("clause_id") == clause_id for c in mapped_clauses):
                    evidence_sources.append({
                        "work_product_type": WorkProductType.VULNERABILITY.value,
                        "work_product_id": str(vuln.id),
                        "evidence_summary": f"Vulnerability: {vuln.title}",
                        "evidence_extract": f"{vuln.title}\n{vuln.description}",
                        "link_type": "supports",
                        "relevance": "high" if vuln.severity.value in ["critical", "high"] else "medium"
                    })
        
        # Add scan evidence
        for scan in scans:
            if scan.status.value == "completed":
                evidence_sources.append({
                    "work_product_type": WorkProductType.SCAN.value,
                    "work_product_id": str(scan.id),
                    "evidence_summary": f"Security scan completed: {scan.scan_type.value}",
                    "link_type": "supports",
                    "relevance": "high"
                })
        
        # Add remediation evidence
        for remediation in remediations:
            if remediation.status.value in ["verified", "applied"]:
                evidence_sources.append({
                    "work_product_type": WorkProductType.REMEDIATION.value,
                    "work_product_id": str(remediation.id),
                    "evidence_summary": f"Remediation applied: {remediation.remediation_type.value}",
                    "link_type": "supports",
                    "relevance": "high"
                })
        
        # Build argumentation tree
        root_argument = self.argumentation_engine.build_argumentation_tree(
            case, root_claim, evidence_sources, clause_id
        )
        
        # Update case work products
        case.work_products = [
            {
                "type": source.get("work_product_type"),
                "id": source.get("work_product_id")
            }
            for source in evidence_sources
        ]
        
        self.db.commit()
        
        return case
    
    def add_supplier_evidence(
        self,
        case: Case,
        supplier_id: str,
        supplier_name: str,
        evidence: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Add evidence from a supplier to the case."""
        
        # Get or create root argument
        if not case.root_claim:
            root_claim = f"Cybersecurity case: {case.title}"
            root_argument = self.argumentation_engine.create_root_claim(
                case, root_claim, case.description, case.target_clause
            )
        else:
            root_argument = self.db.query(CaseArgument).filter(
                CaseArgument.id == case.root_claim
            ).first()
        
        if not root_argument:
            return {"error": "Failed to get root argument"}
        
        # Create supplier argument
        supplier_argument = self.supplier_stitcher._create_supplier_argument(
            case, root_argument.id, supplier_id, supplier_name, [], evidence
        )
        
        # Update case suppliers
        suppliers = case.suppliers or []
        suppliers.append({
            "supplier_id": supplier_id,
            "supplier_name": supplier_name,
            "evidence_count": len(evidence)
        })
        case.suppliers = suppliers
        
        # Update supplier evidence map
        supplier_evidence_map = case.supplier_evidence_map or {}
        supplier_evidence_map[supplier_id] = {
            "argument_id": str(supplier_argument.id),
            "evidence_ids": [e.get("id") for e in evidence],
            "work_product_ids": [e.get("work_product_id") for e in evidence if e.get("work_product_id")]
        }
        case.supplier_evidence_map = supplier_evidence_map
        
        self.db.commit()
        
        return {
            "supplier_id": supplier_id,
            "argument_id": str(supplier_argument.id),
            "evidence_added": len(evidence)
        }
    
    def stitch_suppliers(
        self,
        case: Case,
        supplier_cases: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Stitch multiple supplier cases together."""
        
        return self.supplier_stitcher.stitch_supplier_cases(case, supplier_cases)
    
    def link_work_product_to_case(
        self,
        case: Case,
        work_product_type: str,
        work_product_id: str,
        argument_id: Optional[str] = None,
        link_type: str = "supports",
        evidence_extract: Optional[str] = None,
        relevance: str = "high",
        supplier_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Link a work product to a case argument."""
        
        # Check if work product already exists in case
        work_products = case.work_products or []
        existing_wp = next(
            (wp for wp in work_products if wp.get("id") == work_product_id and wp.get("type") == work_product_type),
            None
        )
        
        # Add work product to case if not already present
        if not existing_wp:
            work_products.append({
                "type": work_product_type,
                "id": work_product_id,
                "linked_at": datetime.utcnow().isoformat()
            })
            case.work_products = work_products
            self.db.commit()
        
        # Try to link to argument if argument_id provided or root_claim exists
        link = None
        if argument_id or case.root_claim:
            try:
                arg_id = argument_id or str(case.root_claim)
                link = self.argumentation_engine.link_work_product(
                    case, arg_id, work_product_type, work_product_id,
                    link_type, evidence_extract, relevance, supplier_id
                )
            except Exception as e:
                # If linking to argument fails, still return success for work product addition
                print(f"Warning: Could not link work product to argument: {e}")
        
        # Refresh case to get updated work products
        self.db.refresh(case)
        
        return {
            "linked": True,
            "link": link,
            "work_product_type": work_product_type,
            "work_product_id": work_product_id,
            "work_products": case.work_products or []
        }
    
    def get_case_structure(
        self,
        case: Case
    ) -> Dict[str, Any]:
        """Get the complete case structure with argumentation tree."""
        
        # Get argumentation tree
        argumentation_tree = self.argumentation_engine.get_argumentation_tree(case)
        
        # Get supplier information
        suppliers = case.suppliers or []
        supplier_evidence_map = case.supplier_evidence_map or {}
        
        # Get stitches
        from app.models.case import CaseStitch
        stitches = self.db.query(CaseStitch).filter(CaseStitch.case_id == case.id).all()
        
        return {
            "case_id": str(case.id),
            "project_id": str(case.project_id),
            "case_title": case.title,
            "case_description": case.description,
            "case_type": case.case_type,
            "status": case.status.value,
            "target_standard": case.target_standard,
            "target_clause": case.target_clause,
            "case_scope": case.case_scope,
            "suppliers": suppliers,
            "supplier_evidence_map": supplier_evidence_map,
            "work_products": case.work_products or [],
            "argumentation_tree": argumentation_tree,
            "stitches": [self._stitch_to_dict(s) for s in stitches],
            "created_at": case.created_at.isoformat() if case.created_at else None,
            "created_by": case.created_by
        }
    
    def _stitch_to_dict(self, stitch) -> Dict[str, Any]:
        """Convert stitch to dictionary."""
        return {
            "stitch_id": str(stitch.id),
            "source_supplier": stitch.source_supplier,
            "target_supplier": stitch.target_supplier,
            "stitching_rationale": stitch.stitching_rationale,
            "consistency_check": stitch.consistency_check,
            "gaps_identified": stitch.gaps_identified or []
        }
    
    def export_case(
        self,
        case: Case,
        format: str = "json"
    ) -> Dict[str, Any]:
        """Export case in specified format."""
        
        case_structure = self.get_case_structure(case)
        
        if format == "json":
            return case_structure
        elif format == "structured":
            return self._export_structured(case, case_structure)
        else:
            return case_structure
    
    def _export_structured(
        self,
        case: Case,
        case_structure: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Export case in structured format for reports."""
        
        return {
            "case_header": {
                "title": case.title,
                "description": case.description,
                "case_type": case.case_type,
                "target_standard": case.target_standard,
                "target_clause": case.target_clause,
                "status": case.status.value,
                "created_at": case.created_at.isoformat() if case.created_at else None,
                "created_by": case.created_by
            },
            "executive_summary": {
                "root_claim": case_structure.get("argumentation_tree", {}).get("root_claim", {}).get("claim"),
                "argument_strength": case_structure.get("argumentation_tree", {}).get("root_claim", {}).get("argument_strength"),
                "confidence_level": case_structure.get("argumentation_tree", {}).get("root_claim", {}).get("confidence_level"),
                "evidence_count": case_structure.get("argumentation_tree", {}).get("evidence_count", 0),
                "work_product_count": case_structure.get("argumentation_tree", {}).get("work_product_count", 0)
            },
            "argumentation": case_structure.get("argumentation_tree", {}),
            "suppliers": case_structure.get("suppliers", []),
            "work_products": case_structure.get("work_products", []),
            "stitches": case_structure.get("stitches", [])
        }

