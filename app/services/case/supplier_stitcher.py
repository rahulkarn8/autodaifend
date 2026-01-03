"""Multi-Supplier Case Stitching Engine."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.case import Case, CaseArgument, CaseStitch, ArgumentType
from app.services.case.argumentation_engine import ArgumentationEngine


class SupplierStitcher:
    """
    Multi-supplier case stitching engine.
    
    Combines evidence and arguments from multiple suppliers into a unified case.
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.argumentation_engine = ArgumentationEngine(db)
    
    def stitch_supplier_cases(
        self,
        case: Case,
        supplier_cases: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Stitch multiple supplier cases into a unified case.
        
        Args:
            case: Main case to stitch into
            supplier_cases: List of supplier case data with arguments and evidence
        """
        
        if not supplier_cases:
            return {"error": "No supplier cases provided"}
        
        # Get or create root claim
        if not case.root_claim:
            root_claim = f"Unified cybersecurity case for {case.title}"
            root_argument = self.argumentation_engine.create_root_claim(
                case, root_claim, f"Multi-supplier case combining {len(supplier_cases)} suppliers"
            )
        else:
            root_argument = self.db.query(CaseArgument).filter(
                CaseArgument.id == case.root_claim
            ).first()
        
        if not root_argument:
            return {"error": "Failed to create root argument"}
        
        # Track suppliers
        suppliers = []
        supplier_evidence_map = {}
        stitches = []
        
        # Process each supplier case
        for supplier_case in supplier_cases:
            supplier_id = supplier_case.get("supplier_id", f"supplier_{len(suppliers) + 1}")
            supplier_name = supplier_case.get("supplier_name", supplier_id)
            supplier_arguments = supplier_case.get("arguments", [])
            supplier_evidence = supplier_case.get("evidence", [])
            
            suppliers.append({
                "supplier_id": supplier_id,
                "supplier_name": supplier_name,
                "arguments_count": len(supplier_arguments),
                "evidence_count": len(supplier_evidence)
            })
            
            # Create supplier-specific argument
            supplier_argument = self._create_supplier_argument(
                case, root_argument.id, supplier_id, supplier_name, supplier_arguments, supplier_evidence
            )
            
            # Track evidence
            supplier_evidence_map[supplier_id] = {
                "argument_id": str(supplier_argument.id),
                "evidence_ids": [e.get("id") for e in supplier_evidence],
                "work_product_ids": [e.get("work_product_id") for e in supplier_evidence if e.get("work_product_id")]
            }
            
            # Create stitch to root
            stitch = self._create_stitch(
                case, root_argument.id, supplier_argument.id, supplier_id, "root"
            )
            stitches.append(stitch)
        
        # Stitch supplier cases together
        inter_supplier_stitches = self._stitch_suppliers_together(
            case, supplier_cases, supplier_evidence_map
        )
        stitches.extend(inter_supplier_stitches)
        
        # Check consistency
        consistency_check = self._check_consistency(case, supplier_cases)
        
        # Identify gaps
        gaps = self._identify_gaps(case, supplier_cases)
        
        # Update case
        case.suppliers = suppliers
        case.supplier_evidence_map = supplier_evidence_map
        self.db.commit()
        
        return {
            "case_id": str(case.id),
            "suppliers": suppliers,
            "supplier_evidence_map": supplier_evidence_map,
            "stitches": [self._stitch_to_dict(s) for s in stitches],
            "consistency_check": consistency_check,
            "gaps": gaps,
            "stitched_at": datetime.utcnow().isoformat()
        }
    
    def _create_supplier_argument(
        self,
        case: Case,
        parent_argument_id: str,
        supplier_id: str,
        supplier_name: str,
        supplier_arguments: List[Dict[str, Any]],
        supplier_evidence: List[Dict[str, Any]]
    ) -> CaseArgument:
        """Create an argument representing a supplier's case."""
        
        # Aggregate supplier evidence
        evidence_summary = f"Evidence from {supplier_name}: {len(supplier_evidence)} items"
        work_product_links = []
        
        for evidence in supplier_evidence:
            work_product_links.append({
                "work_product_type": evidence.get("work_product_type"),
                "work_product_id": evidence.get("work_product_id"),
                "evidence_extract": evidence.get("evidence_extract"),
                "relevance": evidence.get("relevance", "high"),
                "supplier_id": supplier_id
            })
        
        supplier_argument = CaseArgument(
            case_id=case.id,
            argument_type=ArgumentType.EVIDENCE,
            parent_argument_id=parent_argument_id,
            claim=f"{supplier_name} provides evidence supporting the case",
            description=f"Supplier case from {supplier_name} with {len(supplier_arguments)} arguments and {len(supplier_evidence)} evidence items",
            evidence_summary=evidence_summary,
            work_product_links=work_product_links,
            evidence_items=[{"supplier_id": supplier_id, "evidence": e} for e in supplier_evidence],
            reasoning=f"Evidence from {supplier_name} supports the overall case claim",
            supplier_id=supplier_id,
            supplier_evidence=supplier_evidence,
            argument_strength="moderate",
            confidence_level="medium",
            argument_metadata={
                "supplier_name": supplier_name,
                "supplier_arguments_count": len(supplier_arguments),
                "supplier_evidence_count": len(supplier_evidence)
            }
        )
        
        self.db.add(supplier_argument)
        self.db.commit()
        self.db.refresh(supplier_argument)
        
        return supplier_argument
    
    def _create_stitch(
        self,
        case: Case,
        source_argument_id: str,
        target_argument_id: str,
        source_supplier: str,
        target_supplier: str
    ) -> CaseStitch:
        """Create a stitch between two arguments."""
        
        stitch = CaseStitch(
            case_id=case.id,
            source_supplier=source_supplier,
            target_supplier=target_supplier,
            source_argument_id=source_argument_id,
            target_argument_id=target_argument_id,
            stitching_rationale=f"Stitching {source_supplier} case to {target_supplier} case",
            consistency_check=True,
            gaps_identified=[],
            stitch_metadata={
                "stitched_at": datetime.utcnow().isoformat()
            }
        )
        
        self.db.add(stitch)
        self.db.commit()
        self.db.refresh(stitch)
        
        return stitch
    
    def _stitch_suppliers_together(
        self,
        case: Case,
        supplier_cases: List[Dict[str, Any]],
        supplier_evidence_map: Dict[str, Any]
    ) -> List[CaseStitch]:
        """Stitch supplier cases together based on common evidence or complementary arguments."""
        
        stitches = []
        
        # Find complementary arguments between suppliers
        for i, supplier_case1 in enumerate(supplier_cases):
            supplier_id1 = supplier_case1.get("supplier_id", f"supplier_{i+1}")
            arguments1 = supplier_case1.get("arguments", [])
            
            for j, supplier_case2 in enumerate(supplier_cases[i+1:], start=i+1):
                supplier_id2 = supplier_case2.get("supplier_id", f"supplier_{j+1}")
                arguments2 = supplier_case2.get("arguments", [])
                
                # Check for complementary evidence
                if self._are_complementary(supplier_case1, supplier_case2):
                    source_arg_id = supplier_evidence_map[supplier_id1]["argument_id"]
                    target_arg_id = supplier_evidence_map[supplier_id2]["argument_id"]
                    
                    stitch = self._create_stitch(
                        case, source_arg_id, target_arg_id, supplier_id1, supplier_id2
                    )
                    stitches.append(stitch)
        
        return stitches
    
    def _are_complementary(
        self,
        supplier_case1: Dict[str, Any],
        supplier_case2: Dict[str, Any]
    ) -> bool:
        """Check if two supplier cases are complementary."""
        
        # Check for overlapping evidence types
        evidence_types1 = set(e.get("work_product_type") for e in supplier_case1.get("evidence", []))
        evidence_types2 = set(e.get("work_product_type") for e in supplier_case2.get("evidence", []))
        
        # Complementary if they have different evidence types or support same clauses
        return len(evidence_types1.intersection(evidence_types2)) > 0 or len(evidence_types1.union(evidence_types2)) > len(evidence_types1)
    
    def _check_consistency(
        self,
        case: Case,
        supplier_cases: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Check consistency between supplier cases."""
        
        inconsistencies = []
        consistent_areas = []
        
        # Check for conflicting evidence
        for i, supplier_case1 in enumerate(supplier_cases):
            supplier_id1 = supplier_case1.get("supplier_id", f"supplier_{i+1}")
            evidence1 = supplier_case1.get("evidence", [])
            
            for j, supplier_case2 in enumerate(supplier_cases[i+1:], start=i+1):
                supplier_id2 = supplier_case2.get("supplier_id", f"supplier_{j+1}")
                evidence2 = supplier_case2.get("evidence", [])
                
                # Check for conflicts
                conflicts = self._find_conflicts(evidence1, evidence2)
                if conflicts:
                    inconsistencies.append({
                        "supplier1": supplier_id1,
                        "supplier2": supplier_id2,
                        "conflicts": conflicts
                    })
                else:
                    consistent_areas.append({
                        "supplier1": supplier_id1,
                        "supplier2": supplier_id2,
                        "status": "consistent"
                    })
        
        return {
            "consistent": len(inconsistencies) == 0,
            "inconsistencies": inconsistencies,
            "consistent_areas": consistent_areas,
            "consistency_score": len(consistent_areas) / max(1, len(consistent_areas) + len(inconsistencies))
        }
    
    def _find_conflicts(
        self,
        evidence1: List[Dict[str, Any]],
        evidence2: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Find conflicts between two evidence sets."""
        
        conflicts = []
        
        # Check for contradictory findings
        for e1 in evidence1:
            for e2 in evidence2:
                # Check if same work product but different conclusions
                if (e1.get("work_product_id") == e2.get("work_product_id") and
                    e1.get("work_product_type") == e2.get("work_product_type")):
                    
                    # Check for contradictions
                    if self._are_contradictory(e1, e2):
                        conflicts.append({
                            "evidence1": e1,
                            "evidence2": e2,
                            "conflict_type": "contradictory_findings"
                        })
        
        return conflicts
    
    def _are_contradictory(
        self,
        evidence1: Dict[str, Any],
        evidence2: Dict[str, Any]
    ) -> bool:
        """Check if two evidence items are contradictory."""
        
        # Check for opposite conclusions
        conclusion1 = evidence1.get("conclusion", "").lower()
        conclusion2 = evidence2.get("conclusion", "").lower()
        
        contradictory_pairs = [
            ("compliant", "non_compliant"),
            ("secure", "vulnerable"),
            ("passed", "failed"),
            ("safe", "unsafe")
        ]
        
        for pair in contradictory_pairs:
            if (pair[0] in conclusion1 and pair[1] in conclusion2) or \
               (pair[1] in conclusion1 and pair[0] in conclusion2):
                return True
        
        return False
    
    def _identify_gaps(
        self,
        case: Case,
        supplier_cases: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Identify gaps in the stitched case."""
        
        gaps = []
        
        # Collect all evidence types
        all_evidence_types = set()
        for supplier_case in supplier_cases:
            for evidence in supplier_case.get("evidence", []):
                all_evidence_types.add(evidence.get("work_product_type"))
        
        # Check for missing evidence types
        expected_types = [
            "scan", "scan_result", "vulnerability", "remediation",
            "compliance_check", "threat_analysis"
        ]
        
        missing_types = set(expected_types) - all_evidence_types
        if missing_types:
            gaps.append({
                "type": "missing_evidence_types",
                "missing_types": list(missing_types),
                "severity": "medium"
            })
        
        # Check for coverage gaps
        if len(supplier_cases) < 2:
            gaps.append({
                "type": "insufficient_suppliers",
                "message": "Case requires evidence from multiple suppliers",
                "severity": "high"
            })
        
        return gaps
    
    def _stitch_to_dict(self, stitch: CaseStitch) -> Dict[str, Any]:
        """Convert stitch to dictionary."""
        return {
            "stitch_id": str(stitch.id),
            "source_supplier": stitch.source_supplier,
            "target_supplier": stitch.target_supplier,
            "source_argument_id": str(stitch.source_argument_id),
            "target_argument_id": str(stitch.target_argument_id),
            "stitching_rationale": stitch.stitching_rationale,
            "consistency_check": stitch.consistency_check,
            "gaps_identified": stitch.gaps_identified or []
        }

