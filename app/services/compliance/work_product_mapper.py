"""
ISO 21434 Work Product Mapper
==============================
Maps compliance clauses to ISO 21434 work products with full traceability.
"""
from typing import Dict, List, Any, Optional
from app.models.compliance import ComplianceStandard


class ISO21434WorkProductMapper:
    """Maps compliance clauses to ISO 21434 work products."""
    
    # ISO 21434 Work Products (from standard)
    WORK_PRODUCTS = {
        "WP-01": {
            "id": "WP-01",
            "name": "Cybersecurity Management Plan",
            "description": "Overall cybersecurity management approach",
            "clauses": ["6.1", "6.2", "6.3"],
            "category": "Management"
        },
        "WP-02": {
            "id": "WP-02",
            "name": "Cybersecurity Goals",
            "description": "High-level cybersecurity objectives",
            "clauses": ["6.4.1"],
            "category": "Requirements"
        },
        "WP-03": {
            "id": "WP-03",
            "name": "Cybersecurity Requirements",
            "description": "Detailed security requirements specification",
            "clauses": ["6.4.2", "6.4.3", "6.4.4", "6.4.5", "6.4.6", "6.4.7", "6.4.8", "6.4.9"],
            "category": "Requirements"
        },
        "WP-04": {
            "id": "WP-04",
            "name": "TARA (Threat Analysis and Risk Assessment)",
            "description": "Threat analysis and risk assessment results",
            "clauses": ["6.5", "6.6"],
            "category": "Analysis"
        },
        "WP-05": {
            "id": "WP-05",
            "name": "Cybersecurity Concept",
            "description": "Security architecture and design concept",
            "clauses": ["6.7"],
            "category": "Design"
        },
        "WP-06": {
            "id": "WP-06",
            "name": "Cybersecurity Specification",
            "description": "Detailed security specification",
            "clauses": ["6.8"],
            "category": "Specification"
        },
        "WP-07": {
            "id": "WP-07",
            "name": "Cybersecurity Integration and Testing",
            "description": "Integration and testing results",
            "clauses": ["7.1", "7.2"],
            "category": "Testing"
        },
        "WP-08": {
            "id": "WP-08",
            "name": "Cybersecurity Validation",
            "description": "Validation results and evidence",
            "clauses": ["7.3"],
            "category": "Validation"
        },
        "WP-09": {
            "id": "WP-09",
            "name": "Cybersecurity Assessment",
            "description": "Overall cybersecurity assessment",
            "clauses": ["8.1", "8.2"],
            "category": "Assessment"
        },
        "WP-10": {
            "id": "WP-10",
            "name": "Cybersecurity Case",
            "description": "Complete cybersecurity case documentation",
            "clauses": ["8.3", "8.4", "8.5"],
            "category": "Case"
        },
        "WP-11": {
            "id": "WP-11",
            "name": "Cybersecurity Monitoring",
            "description": "Runtime monitoring and incident response",
            "clauses": ["9.1", "9.2"],
            "category": "Operations"
        },
        "WP-12": {
            "id": "WP-12",
            "name": "Cybersecurity Update Management",
            "description": "Update and patch management",
            "clauses": ["9.3"],
            "category": "Operations"
        }
    }
    
    def map_clause_to_work_products(self, clause_id: str) -> List[Dict[str, Any]]:
        """Map a compliance clause to ISO 21434 work products."""
        work_products = []
        
        # Extract clause section (e.g., "6.4.2.1" -> "6.4.2")
        clause_section = ".".join(clause_id.split(".")[:2])
        
        for wp_id, wp_info in self.WORK_PRODUCTS.items():
            # Check if clause matches any work product clause
            for wp_clause in wp_info["clauses"]:
                if clause_id.startswith(wp_clause) or clause_section.startswith(wp_clause):
                    work_products.append({
                        "work_product_id": wp_id,
                        "work_product_name": wp_info["name"],
                        "work_product_description": wp_info["description"],
                        "category": wp_info["category"],
                        "clause_id": clause_id,
                        "relevance": self._calculate_relevance(clause_id, wp_clause)
                    })
        
        return work_products
    
    def _calculate_relevance(self, clause_id: str, wp_clause: str) -> str:
        """Calculate relevance level between clause and work product."""
        if clause_id.startswith(wp_clause):
            return "direct"
        elif clause_id.split(".")[0] == wp_clause.split(".")[0]:
            return "high"
        else:
            return "medium"
    
    def get_work_products_for_clauses(self, clause_ids: List[str]) -> Dict[str, List[Dict[str, Any]]]:
        """Get work products for multiple clauses."""
        result = {}
        for clause_id in clause_ids:
            result[clause_id] = self.map_clause_to_work_products(clause_id)
        return result
    
    def get_all_work_products(self) -> List[Dict[str, Any]]:
        """Get all ISO 21434 work products."""
        return list(self.WORK_PRODUCTS.values())

