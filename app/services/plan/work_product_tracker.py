"""Work Product Tracking for Cybersecurity Plans."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.plan import Plan, Activity, WorkProduct, WorkProductStatus
from app.models.scan import Scan
from app.models.vulnerability import Vulnerability
from app.models.remediation import Remediation
from app.models.compliance import ComplianceCheck


class WorkProductTracker:
    """
    Tracks work products for cybersecurity plans.
    
    Features:
    - Automatic work product creation from activities
    - Linking to actual deliverables (scans, reports, etc.)
    - Progress tracking
    - Quality and compliance scoring
    """
    
    def __init__(self, db: Session):
        self.db = db
    
    def create_work_products_for_activity(
        self,
        activity: Activity,
        work_product_definitions: Optional[List[Dict[str, Any]]] = None
    ) -> List[WorkProduct]:
        """
        Create work products for an activity.
        
        Args:
            activity: The activity
            work_product_definitions: Optional list of work product definitions
        
        Returns:
            List of WorkProduct objects
        """
        
        if not work_product_definitions:
            # Auto-generate based on activity type
            work_product_definitions = self._generate_work_products_for_activity(activity)
        
        work_products = []
        
        for wp_def in work_product_definitions:
            work_product = WorkProduct(
                plan_id=activity.plan_id,
                activity_id=activity.id,
                title=wp_def.get("title", f"Work Product for {activity.title}"),
                description=wp_def.get("description"),
                work_product_type=wp_def.get("work_product_type", "general"),
                status=WorkProductStatus.NOT_STARTED,
                due_date=activity.planned_end_date,
                assigned_to=activity.assigned_to,
                work_product_metadata=wp_def.get("metadata", {})
            )
            
            self.db.add(work_product)
            work_products.append(work_product)
        
        self.db.commit()
        
        # Update plan work product count
        plan = self.db.query(Plan).filter(Plan.id == activity.plan_id).first()
        if plan:
            plan.work_products_count = len(work_products)
            self.db.commit()
        
        return work_products
    
    def _generate_work_products_for_activity(
        self,
        activity: Activity
    ) -> List[Dict[str, Any]]:
        """Generate work product definitions for an activity."""
        
        activity_type = activity.activity_type.lower() if activity.activity_type else ""
        work_products = []
        
        if "scan" in activity_type:
            work_products.append({
                "title": f"Security Scan Report - {activity.title}",
                "description": "Detailed security scan report with findings and recommendations",
                "work_product_type": "scan_report",
                "metadata": {
                    "expected_format": "pdf",
                    "sections": ["executive_summary", "findings", "recommendations"]
                }
            })
            work_products.append({
                "title": f"Scan Results Data - {activity.title}",
                "description": "Raw scan results data in structured format",
                "work_product_type": "scan_data",
                "metadata": {
                    "expected_format": "json",
                    "includes": ["vulnerabilities", "compliance_mapping"]
                }
            })
        
        elif "remediation" in activity_type:
            work_products.append({
                "title": f"Remediation Plan - {activity.title}",
                "description": "Detailed plan for remediating identified vulnerabilities",
                "work_product_type": "remediation_plan",
                "metadata": {
                    "expected_format": "document",
                    "includes": ["fixes", "timeline", "verification"]
                }
            })
            work_products.append({
                "title": f"Code Fixes - {activity.title}",
                "description": "Actual code fixes and patches",
                "work_product_type": "code_fix",
                "metadata": {
                    "expected_format": "code",
                    "includes": ["patches", "test_results"]
                }
            })
        
        elif "compliance" in activity_type:
            work_products.append({
                "title": f"Compliance Report - {activity.title}",
                "description": "Compliance verification report",
                "work_product_type": "compliance_report",
                "metadata": {
                    "expected_format": "pdf",
                    "includes": ["compliance_scores", "evidence", "gaps"]
                }
            })
            work_products.append({
                "title": f"Compliance Evidence Bundle - {activity.title}",
                "description": "Collection of evidence supporting compliance",
                "work_product_type": "evidence_bundle",
                "metadata": {
                    "expected_format": "archive",
                    "includes": ["scans", "remediations", "documents"]
                }
            })
        
        elif "threat" in activity_type or "tara" in activity_type:
            work_products.append({
                "title": f"Threat Analysis Report - {activity.title}",
                "description": "Threat analysis and risk assessment report",
                "work_product_type": "threat_report",
                "metadata": {
                    "expected_format": "pdf",
                    "includes": ["threat_scenarios", "risk_scores", "mitigations"]
                }
            })
            work_products.append({
                "title": f"Attack Trees - {activity.title}",
                "description": "Attack tree diagrams and analysis",
                "work_product_type": "attack_tree",
                "metadata": {
                    "expected_format": "diagram",
                    "includes": ["attack_paths", "vulnerabilities"]
                }
            })
        
        else:
            # Default work product
            work_products.append({
                "title": f"Deliverable - {activity.title}",
                "description": f"Work product for {activity.title}",
                "work_product_type": "general",
                "metadata": {}
            })
        
        return work_products
    
    def link_work_product_to_scan(
        self,
        work_product: WorkProduct,
        scan: Scan
    ) -> WorkProduct:
        """Link a work product to a scan."""
        
        work_product.linked_scan_id = scan.id
        work_product.status = WorkProductStatus.COMPLETED if scan.status.value == "completed" else WorkProductStatus.IN_PROGRESS
        work_product.completed_date = scan.completed_at
        
        # Update progress
        if scan.status.value == "completed":
            work_product.progress_percentage = 100.0
        
        self.db.commit()
        return work_product
    
    def link_work_product_to_vulnerability(
        self,
        work_product: WorkProduct,
        vulnerability: Vulnerability
    ) -> WorkProduct:
        """Link a work product to a vulnerability."""
        
        work_product.linked_vulnerability_id = vulnerability.id
        self.db.commit()
        return work_product
    
    def link_work_product_to_remediation(
        self,
        work_product: WorkProduct,
        remediation: Remediation
    ) -> WorkProduct:
        """Link a work product to a remediation."""
        
        work_product.linked_remediation_id = remediation.id
        if remediation.status.value in ["verified", "applied"]:
            work_product.status = WorkProductStatus.COMPLETED
            work_product.progress_percentage = 100.0
            work_product.completed_date = datetime.utcnow()
        
        self.db.commit()
        return work_product
    
    def link_work_product_to_compliance_check(
        self,
        work_product: WorkProduct,
        compliance_check: ComplianceCheck
    ) -> WorkProduct:
        """Link a work product to a compliance check."""
        
        work_product.linked_compliance_check_id = compliance_check.id
        work_product.compliance_score = compliance_check.compliance_score
        
        if compliance_check.status.value == "compliant":
            work_product.status = WorkProductStatus.APPROVED
            work_product.approval_status = "approved"
        elif compliance_check.status.value == "non_compliant":
            work_product.status = WorkProductStatus.REJECTED
            work_product.approval_status = "rejected"
        
        self.db.commit()
        return work_product
    
    def update_work_product_progress(
        self,
        work_product: WorkProduct,
        progress_percentage: float,
        status: Optional[WorkProductStatus] = None
    ) -> WorkProduct:
        """Update work product progress."""
        
        work_product.progress_percentage = max(0.0, min(100.0, progress_percentage))
        
        if status:
            work_product.status = status
        
        # Auto-update status based on progress
        if work_product.progress_percentage >= 100.0:
            work_product.status = WorkProductStatus.COMPLETED
            work_product.completed_date = datetime.utcnow()
        elif work_product.progress_percentage > 0:
            work_product.status = WorkProductStatus.IN_PROGRESS
        
        self.db.commit()
        
        # Update plan progress
        self._update_plan_progress(work_product.plan_id)
        
        return work_product
    
    def _update_plan_progress(self, plan_id: str):
        """Update plan progress based on work products."""
        
        plan = self.db.query(Plan).filter(Plan.id == plan_id).first()
        if not plan:
            return
        
        work_products = self.db.query(WorkProduct).filter(
            WorkProduct.plan_id == plan_id
        ).all()
        
        if work_products:
            total_progress = sum(wp.progress_percentage or 0.0 for wp in work_products)
            plan.progress_percentage = total_progress / len(work_products)
            
            completed = sum(1 for wp in work_products if wp.status == WorkProductStatus.COMPLETED)
            plan.completed_work_products_count = completed
            plan.work_products_count = len(work_products)
        
        # Update activity progress
        activities = self.db.query(Activity).filter(Activity.plan_id == plan_id).all()
        if activities:
            completed_activities = sum(
                1 for a in activities
                if a.status.value == "completed"
            )
            plan.completed_activities_count = completed_activities
            plan.activities_count = len(activities)
        
        self.db.commit()
    
    def get_work_products_for_plan(
        self,
        plan: Plan,
        status: Optional[WorkProductStatus] = None
    ) -> List[WorkProduct]:
        """Get all work products for a plan."""
        
        query = self.db.query(WorkProduct).filter(WorkProduct.plan_id == plan.id)
        
        if status:
            query = query.filter(WorkProduct.status == status)
        
        return query.all()
    
    def get_work_product_summary(
        self,
        plan: Plan
    ) -> Dict[str, Any]:
        """Get summary of work products for a plan."""
        
        work_products = self.get_work_products_for_plan(plan)
        
        summary = {
            "total": len(work_products),
            "by_status": {},
            "by_type": {},
            "completed": 0,
            "in_progress": 0,
            "not_started": 0,
            "average_progress": 0.0
        }
        
        total_progress = 0.0
        
        for wp in work_products:
            # Count by status
            status_key = wp.status.value if wp.status else "unknown"
            summary["by_status"][status_key] = summary["by_status"].get(status_key, 0) + 1
            
            # Count by type
            type_key = wp.work_product_type or "unknown"
            summary["by_type"][type_key] = summary["by_type"].get(type_key, 0) + 1
            
            # Count by progress
            if wp.status == WorkProductStatus.COMPLETED:
                summary["completed"] += 1
            elif wp.status == WorkProductStatus.IN_PROGRESS:
                summary["in_progress"] += 1
            else:
                summary["not_started"] += 1
            
            total_progress += wp.progress_percentage or 0.0
        
        if work_products:
            summary["average_progress"] = total_progress / len(work_products)
        
        return summary

