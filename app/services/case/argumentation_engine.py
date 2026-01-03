"""Structured Argumentation Engine for Cybersecurity Cases."""
from typing import List, Dict, Any, Optional, Tuple
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.case import Case, CaseArgument, ArgumentType, CaseStatus, WorkProductType
from app.models.project import Project
from app.models.vulnerability import Vulnerability
from app.models.scan import Scan, ScanResult
from app.models.remediation import Remediation
from app.models.compliance import ComplianceCheck
from app.models.threat import Threat
from app.services.compliance.clause_mapper import ClauseMapper


class ArgumentationEngine:
    """
    Structured argumentation engine for building cybersecurity cases.
    
    Implements:
    - Claim-evidence-reasoning structure
    - Evidence linking to work products
    - Argument strength assessment
    - Counter-argument handling
    - Multi-level argumentation trees
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.clause_mapper = ClauseMapper()
    
    def create_root_claim(
        self,
        case: Case,
        claim: str,
        description: str,
        target_clause: Optional[str] = None
    ) -> CaseArgument:
        """Create the root claim for a case."""
        
        root_argument = CaseArgument(
            case_id=case.id,
            argument_type=ArgumentType.CLAIM,
            claim=claim,
            description=description,
            compliance_clauses=[target_clause] if target_clause else [],
            argument_strength="moderate",  # Will be updated based on evidence
            confidence_level="medium",
            argument_metadata={
                "is_root": True,
                "created_at": datetime.utcnow().isoformat()
            }
        )
        
        self.db.add(root_argument)
        self.db.commit()
        self.db.refresh(root_argument)
        
        # Update case with root claim
        case.root_claim = root_argument.id
        self.db.commit()
        
        return root_argument
    
    def add_evidence_argument(
        self,
        case: Case,
        parent_argument_id: str,
        evidence_summary: str,
        work_product_links: List[Dict[str, Any]],
        reasoning: str,
        argument_strength: str = "moderate"
    ) -> CaseArgument:
        """Add an evidence argument supporting a claim."""
        
        # Extract evidence items from work product links
        evidence_items = []
        for link in work_product_links:
            evidence_items.append({
                "work_product_type": link.get("work_product_type"),
                "work_product_id": link.get("work_product_id"),
                "evidence_extract": link.get("evidence_extract"),
                "relevance": link.get("relevance", "high")
            })
        
        evidence_argument = CaseArgument(
            case_id=case.id,
            argument_type=ArgumentType.EVIDENCE,
            parent_argument_id=parent_argument_id,
            evidence_summary=evidence_summary,
            work_product_links=work_product_links,
            evidence_items=evidence_items,
            reasoning=reasoning,
            argument_strength=argument_strength,
            confidence_level=self._calculate_confidence(work_product_links, evidence_items),
            argument_metadata={
                "evidence_count": len(evidence_items),
                "work_products_count": len(work_product_links)
            }
        )
        
        self.db.add(evidence_argument)
        self.db.commit()
        self.db.refresh(evidence_argument)
        
        # Update parent argument strength
        self._update_argument_strength(parent_argument_id)
        
        return evidence_argument
    
    def add_reasoning_argument(
        self,
        case: Case,
        parent_argument_id: str,
        reasoning: str,
        assumptions: Optional[List[str]] = None,
        counter_arguments: Optional[List[Dict[str, Any]]] = None
    ) -> CaseArgument:
        """Add a reasoning argument explaining how evidence supports a claim."""
        
        reasoning_argument = CaseArgument(
            case_id=case.id,
            argument_type=ArgumentType.REASONING,
            parent_argument_id=parent_argument_id,
            reasoning=reasoning,
            assumptions=assumptions or [],
            counter_arguments=counter_arguments or [],
            argument_strength="moderate",
            confidence_level="medium",
            argument_metadata={
                "assumptions_count": len(assumptions) if assumptions else 0,
                "counter_arguments_count": len(counter_arguments) if counter_arguments else 0
            }
        )
        
        self.db.add(reasoning_argument)
        self.db.commit()
        self.db.refresh(reasoning_argument)
        
        return reasoning_argument
    
    def link_work_product(
        self,
        case: Case,
        argument_id: str,
        work_product_type: str,
        work_product_id: str,
        link_type: str = "supports",
        evidence_extract: Optional[str] = None,
        relevance: str = "high",
        supplier_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Link a work product to an argument as evidence."""
        
        # Get work product details
        work_product = self._get_work_product(work_product_type, work_product_id)
        if not work_product:
            raise ValueError(f"Work product not found: {work_product_type}/{work_product_id}")
        
        # Create work product link
        link = {
            "work_product_type": work_product_type,
            "work_product_id": work_product_id,
            "link_type": link_type,
            "relevance": relevance,
            "evidence_extract": evidence_extract or self._extract_evidence(work_product, work_product_type),
            "evidence_location": self._get_evidence_location(work_product, work_product_type),
            "supplier_id": supplier_id,
            "linked_at": datetime.utcnow().isoformat()
        }
        
        # Update argument with work product link
        argument = self.db.query(CaseArgument).filter(CaseArgument.id == argument_id).first()
        if argument:
            current_links = argument.work_product_links or []
            if isinstance(current_links, list):
                current_links.append(link)
            else:
                current_links = [current_links, link]
            
            argument.work_product_links = current_links
            
            # Update evidence items
            evidence_items = argument.evidence_items or []
            evidence_items.append({
                "type": work_product_type,
                "id": work_product_id,
                "link_type": link_type,
                "relevance": relevance
            })
            argument.evidence_items = evidence_items
            
            # Update argument strength
            argument.argument_strength = self._calculate_argument_strength(argument)
            argument.confidence_level = self._calculate_confidence(
                argument.work_product_links or [],
                argument.evidence_items or []
            )
            
            self.db.commit()
        
        return link
    
    def build_argumentation_tree(
        self,
        case: Case,
        root_claim: str,
        evidence_sources: List[Dict[str, Any]],
        target_clause: Optional[str] = None
    ) -> CaseArgument:
        """Build a complete argumentation tree from evidence sources."""
        
        # Create root claim
        root_argument = self.create_root_claim(
            case, root_claim, f"Case for {case.title}", target_clause
        )
        
        # Process evidence sources
        for evidence_source in evidence_sources:
            work_product_type = evidence_source.get("work_product_type")
            work_product_id = evidence_source.get("work_product_id")
            evidence_summary = evidence_source.get("evidence_summary", "")
            reasoning = evidence_source.get("reasoning", "")
            
            # Link work product
            link = self.link_work_product(
                case,
                str(root_argument.id),
                work_product_type,
                work_product_id,
                link_type=evidence_source.get("link_type", "supports"),
                evidence_extract=evidence_source.get("evidence_extract"),
                relevance=evidence_source.get("relevance", "high"),
                supplier_id=evidence_source.get("supplier_id")
            )
            
            # Add evidence argument if reasoning provided
            if reasoning:
                self.add_evidence_argument(
                    case,
                    str(root_argument.id),
                    evidence_summary,
                    [link],
                    reasoning,
                    argument_strength=evidence_source.get("argument_strength", "moderate")
                )
        
        # Update root argument strength
        self._update_argument_strength(str(root_argument.id))
        
        return root_argument
    
    def _get_work_product(
        self,
        work_product_type: str,
        work_product_id: str
    ) -> Optional[Any]:
        """Get a work product by type and ID."""
        
        if work_product_type == WorkProductType.SCAN.value:
            return self.db.query(Scan).filter(Scan.id == work_product_id).first()
        elif work_product_type == WorkProductType.SCAN_RESULT.value:
            return self.db.query(ScanResult).filter(ScanResult.id == work_product_id).first()
        elif work_product_type == WorkProductType.VULNERABILITY.value:
            return self.db.query(Vulnerability).filter(Vulnerability.id == work_product_id).first()
        elif work_product_type == WorkProductType.REMEDIATION.value:
            return self.db.query(Remediation).filter(Remediation.id == work_product_id).first()
        elif work_product_type == WorkProductType.COMPLIANCE_CHECK.value:
            return self.db.query(ComplianceCheck).filter(ComplianceCheck.id == work_product_id).first()
        elif work_product_type == WorkProductType.THREAT_ANALYSIS.value:
            return self.db.query(Threat).filter(Threat.id == work_product_id).first()
        else:
            return None
    
    def _extract_evidence(
        self,
        work_product: Any,
        work_product_type: str
    ) -> str:
        """Extract evidence text from a work product."""
        
        if work_product_type == WorkProductType.VULNERABILITY.value:
            return f"Vulnerability: {work_product.title}\n{work_product.description}"
        elif work_product_type == WorkProductType.SCAN_RESULT.value:
            return f"Scan Result: {work_product.message}\nRule: {work_product.rule_id}"
        elif work_product_type == WorkProductType.REMEDIATION.value:
            return f"Remediation: {work_product.remediation_type.value}\nStatus: {work_product.status.value}"
        elif work_product_type == WorkProductType.COMPLIANCE_CHECK.value:
            return f"Compliance Check: Status {work_product.status.value}, Score: {work_product.compliance_score}"
        elif work_product_type == WorkProductType.THREAT_ANALYSIS.value:
            return f"Threat: {work_product.title}\nRisk Score: {work_product.risk_score}"
        else:
            return str(work_product)
    
    def _get_evidence_location(
        self,
        work_product: Any,
        work_product_type: str
    ) -> str:
        """Get evidence location within work product."""
        
        if work_product_type == WorkProductType.VULNERABILITY.value:
            return f"{work_product.file_path}:{work_product.line_number}" if work_product.file_path else "N/A"
        elif work_product_type == WorkProductType.SCAN_RESULT.value:
            return f"{work_product.file_path}:{work_product.line_number}" if work_product.file_path else "N/A"
        else:
            return "N/A"
    
    def _calculate_argument_strength(self, argument: CaseArgument) -> str:
        """Calculate argument strength based on evidence."""
        
        evidence_count = len(argument.evidence_items or [])
        work_product_count = len(argument.work_product_links or [])
        
        # Count high relevance evidence
        high_relevance = sum(
            1 for link in (argument.work_product_links or [])
            if link.get("relevance") == "high"
        )
        
        if evidence_count >= 5 and high_relevance >= 3:
            return "strong"
        elif evidence_count >= 2 and high_relevance >= 1:
            return "moderate"
        else:
            return "weak"
    
    def _calculate_confidence(
        self,
        work_product_links: List[Dict[str, Any]],
        evidence_items: List[Dict[str, Any]]
    ) -> str:
        """Calculate confidence level based on evidence quality."""
        
        if not work_product_links and not evidence_items:
            return "low"
        
        # Count high relevance links
        high_relevance = sum(
            1 for link in work_product_links
            if link.get("relevance") == "high"
        )
        
        total = len(work_product_links) or len(evidence_items)
        
        if high_relevance >= total * 0.7:
            return "high"
        elif high_relevance >= total * 0.4:
            return "medium"
        else:
            return "low"
    
    def _update_argument_strength(self, argument_id: str):
        """Update argument strength based on child arguments."""
        
        argument = self.db.query(CaseArgument).filter(CaseArgument.id == argument_id).first()
        if not argument:
            return
        
        # Get child arguments
        child_arguments = self.db.query(CaseArgument).filter(
            CaseArgument.parent_argument_id == argument_id
        ).all()
        
        if child_arguments:
            # Calculate strength from children
            strong_count = sum(1 for a in child_arguments if a.argument_strength == "strong")
            moderate_count = sum(1 for a in child_arguments if a.argument_strength == "moderate")
            
            if strong_count >= len(child_arguments) * 0.6:
                argument.argument_strength = "strong"
            elif strong_count + moderate_count >= len(child_arguments) * 0.6:
                argument.argument_strength = "moderate"
            else:
                argument.argument_strength = "weak"
            
            # Update confidence
            high_confidence = sum(1 for a in child_arguments if a.confidence_level == "high")
            if high_confidence >= len(child_arguments) * 0.7:
                argument.confidence_level = "high"
            elif high_confidence >= len(child_arguments) * 0.4:
                argument.confidence_level = "medium"
            else:
                argument.confidence_level = "low"
            
            self.db.commit()
    
    def get_argumentation_tree(
        self,
        case: Case
    ) -> Dict[str, Any]:
        """Get the complete argumentation tree for a case."""
        
        if not case.root_claim:
            return {"error": "No root claim defined"}
        
        root_argument = self.db.query(CaseArgument).filter(
            CaseArgument.id == case.root_claim
        ).first()
        
        if not root_argument:
            return {"error": "Root argument not found"}
        
        # Build tree recursively
        tree = self._build_tree_recursive(root_argument)
        
        return {
            "case_id": str(case.id),
            "case_title": case.title,
            "root_claim": tree,
            "argument_count": self._count_arguments(case.id),
            "evidence_count": self._count_evidence(case.id),
            "work_product_count": self._count_work_products(case.id)
        }
    
    def _build_tree_recursive(self, argument: CaseArgument) -> Dict[str, Any]:
        """Recursively build argumentation tree."""
        
        # Get child arguments
        child_arguments = self.db.query(CaseArgument).filter(
            CaseArgument.parent_argument_id == argument.id
        ).all()
        
        tree = {
            "argument_id": str(argument.id),
            "argument_type": argument.argument_type.value,
            "claim": argument.claim,
            "description": argument.description,
            "evidence_summary": argument.evidence_summary,
            "reasoning": argument.reasoning,
            "argument_strength": argument.argument_strength,
            "confidence_level": argument.confidence_level,
            "work_product_links": argument.work_product_links or [],
            "evidence_items": argument.evidence_items or [],
            "child_arguments": [self._build_tree_recursive(child) for child in child_arguments]
        }
        
        return tree
    
    def _count_arguments(self, case_id: str) -> int:
        """Count total arguments in case."""
        return self.db.query(CaseArgument).filter(CaseArgument.case_id == case_id).count()
    
    def _count_evidence(self, case_id: str) -> int:
        """Count total evidence items in case."""
        arguments = self.db.query(CaseArgument).filter(CaseArgument.case_id == case_id).all()
        total = 0
        for arg in arguments:
            total += len(arg.evidence_items or [])
        return total
    
    def _count_work_products(self, case_id: str) -> int:
        """Count total work products linked in case."""
        arguments = self.db.query(CaseArgument).filter(CaseArgument.case_id == case_id).all()
        total = 0
        for arg in arguments:
            total += len(arg.work_product_links or [])
        return total

