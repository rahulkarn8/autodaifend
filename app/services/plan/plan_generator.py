"""Cybersecurity Plan Generator - Main orchestration service."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.models.plan import Plan, PlanStatus, Activity, ActivityStatus, WorkProduct
from app.models.project import Project
from app.services.plan.relevance_determiner import RelevanceDeterminer
from app.services.plan.scheduler import PlanScheduler
from app.services.plan.responsibility_assigner import ResponsibilityAssigner
from app.services.plan.work_product_tracker import WorkProductTracker


class PlanGenerator:
    """
    Main cybersecurity plan generator service.
    
    Orchestrates:
    - Plan creation
    - Relevance determination
    - Activity planning and scheduling
    - Responsibility assignment
    - Work product tracking
    """
    
    def __init__(self, db: Session):
        self.db = db
        self.relevance_determiner = RelevanceDeterminer(db)
        self.scheduler = PlanScheduler(db)
        self.responsibility_assigner = ResponsibilityAssigner(db)
        self.work_product_tracker = WorkProductTracker(db)
    
    def generate_plan(
        self,
        project: Project,
        title: str,
        description: Optional[str] = None,
        plan_type: str = "security_plan",
        target_standard: Optional[str] = None,
        target_clause: Optional[str] = None,
        start_date: Optional[datetime] = None,
        created_by: Optional[str] = None
    ) -> Plan:
        """
        Generate a comprehensive cybersecurity plan for a project.
        
        Args:
            project: The project
            title: Plan title
            description: Plan description
            plan_type: Type of plan (security_plan, compliance_plan, remediation_plan)
            target_standard: Target compliance standard
            target_clause: Specific clause ID
            start_date: Plan start date (defaults to now)
            created_by: User who created the plan
        
        Returns:
            Plan object
        """
        
        if not start_date:
            start_date = datetime.utcnow()
        
        # Create plan
        plan = Plan(
            project_id=project.id,
            title=title,
            description=description or f"Cybersecurity plan for {project.name}",
            plan_type=plan_type,
            status=PlanStatus.DRAFT,
            target_standard=target_standard,
            target_clause=target_clause,
            start_date=start_date,
            created_by=created_by,
            plan_metadata={
                "generated_at": datetime.utcnow().isoformat(),
                "project_name": project.name,
                "project_type": project.project_type,
                "platform_type": project.platform_type
            }
        )
        
        self.db.add(plan)
        self.db.commit()
        self.db.refresh(plan)
        
        # Generate relevant activities
        activity_definitions = self.relevance_determiner.get_relevant_activities_for_project(
            project, plan_type
        )
        
        # Schedule activities
        activities = self.scheduler.schedule_activities(plan, activity_definitions, start_date)
        
        # Create work products for each activity
        for activity in activities:
            self.work_product_tracker.create_work_products_for_activity(activity)
        
        # Assign responsibilities
        self.responsibility_assigner.assign_responsibilities_for_plan(plan)
        
        # Update plan timeline
        self.scheduler.update_plan_timeline(plan)
        
        # Update plan status
        plan.status = PlanStatus.ACTIVE
        self.db.commit()
        
        return plan
    
    def generate_compliance_plan(
        self,
        project: Project,
        standard: str,
        clause_id: Optional[str] = None
    ) -> Plan:
        """Generate a compliance-focused plan."""
        
        return self.generate_plan(
            project=project,
            title=f"Compliance Plan - {standard}",
            description=f"Compliance plan for {standard}",
            plan_type="compliance_plan",
            target_standard=standard,
            target_clause=clause_id
        )
    
    def generate_remediation_plan(
        self,
        project: Project,
        vulnerability_ids: Optional[List[str]] = None
    ) -> Plan:
        """Generate a remediation-focused plan."""
        
        plan = self.generate_plan(
            project=project,
            title=f"Remediation Plan - {project.name}",
            description="Plan for remediating identified vulnerabilities",
            plan_type="remediation_plan"
        )
        
        # Add specific remediation activities if vulnerabilities provided
        if vulnerability_ids:
            from app.models.vulnerability import Vulnerability
            vulnerabilities = self.db.query(Vulnerability).filter(
                Vulnerability.id.in_(vulnerability_ids)
            ).all()
            
            for vuln in vulnerabilities:
                activity = Activity(
                    plan_id=plan.id,
                    title=f"Remediate: {vuln.title}",
                    description=vuln.description,
                    activity_type="remediation",
                    relevance_level=self.relevance_determiner.determine_activity_relevance(
                        project, "remediation", context={"vulnerability_id": str(vuln.id)}
                    ),
                    priority="high" if vuln.severity.value in ["critical", "high"] else "medium",
                    is_mandatory=True,
                    status=ActivityStatus.PLANNED,
                    estimated_hours=4.0,
                    compliance_clauses=[
                        clause.get("clause_id") for clause in 
                        self.relevance_determiner._map_vulnerability_to_clauses(vuln)
                    ] if self.relevance_determiner._map_vulnerability_to_clauses(vuln) else []
                )
                self.db.add(activity)
                self.db.commit()
                self.db.refresh(activity)
                
                # Create work products
                self.work_product_tracker.create_work_products_for_activity(activity)
        
        return plan
    
    def get_plan_summary(self, plan: Plan) -> Dict[str, Any]:
        """Get comprehensive summary of a plan."""
        
        activities = self.db.query(Activity).filter(Activity.plan_id == plan.id).all()
        work_products = self.work_product_tracker.get_work_products_for_plan(plan)
        work_product_summary = self.work_product_tracker.get_work_product_summary(plan)
        
        # Calculate critical path
        critical_path = self.scheduler.calculate_critical_path(plan)
        
        return {
            "plan_id": str(plan.id),
            "title": plan.title,
            "status": plan.status.value,
            "progress_percentage": plan.progress_percentage or 0.0,
            "start_date": plan.start_date.isoformat() if plan.start_date else None,
            "end_date": plan.end_date.isoformat() if plan.end_date else None,
            "estimated_duration_days": plan.estimated_duration_days,
            "activities": {
                "total": len(activities),
                "completed": plan.completed_activities_count or 0,
                "in_progress": sum(1 for a in activities if a.status.value == "in_progress"),
                "planned": sum(1 for a in activities if a.status.value == "planned"),
                "by_relevance": {
                    "critical": sum(1 for a in activities if a.relevance_level.value == "critical"),
                    "high": sum(1 for a in activities if a.relevance_level.value == "high"),
                    "medium": sum(1 for a in activities if a.relevance_level.value == "medium"),
                    "low": sum(1 for a in activities if a.relevance_level.value == "low")
                }
            },
            "work_products": work_product_summary,
            "critical_path": critical_path,
            "created_by": plan.created_by,
            "created_at": plan.created_at.isoformat() if plan.created_at else None
        }
    
    def update_plan_progress(self, plan: Plan):
        """Update plan progress based on activities and work products."""
        
        activities = self.db.query(Activity).filter(Activity.plan_id == plan.id).all()
        work_products = self.work_product_tracker.get_work_products_for_plan(plan)
        
        # Calculate activity progress
        if activities:
            completed_activities = sum(1 for a in activities if a.status.value == "completed")
            plan.completed_activities_count = completed_activities
            plan.activities_count = len(activities)
            activity_progress = (completed_activities / len(activities)) * 100.0
        else:
            activity_progress = 0.0
        
        # Calculate work product progress
        if work_products:
            total_wp_progress = sum(wp.progress_percentage or 0.0 for wp in work_products)
            wp_progress = total_wp_progress / len(work_products)
            plan.completed_work_products_count = sum(
                1 for wp in work_products if wp.status.value == "completed"
            )
            plan.work_products_count = len(work_products)
        else:
            wp_progress = 0.0
        
        # Overall progress (weighted average)
        if activities and work_products:
            plan.progress_percentage = (activity_progress * 0.5) + (wp_progress * 0.5)
        elif activities:
            plan.progress_percentage = activity_progress
        elif work_products:
            plan.progress_percentage = wp_progress
        
        # Update status
        if plan.progress_percentage >= 100.0:
            plan.status = PlanStatus.COMPLETED
        elif plan.progress_percentage > 0:
            plan.status = PlanStatus.IN_PROGRESS
        
        self.db.commit()

