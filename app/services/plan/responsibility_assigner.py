"""Responsibility Assignment for Cybersecurity Plans."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime
from app.models.plan import Activity, WorkProduct, Responsibility, Plan
from app.models.user import User, UserRole


class ResponsibilityAssigner:
    """
    Assigns responsibilities for activities and work products.
    
    Features:
    - Role-based assignment
    - Workload balancing
    - Skill matching
    - Automatic assignment based on activity type
    """
    
    def __init__(self, db: Session):
        self.db = db
    
    def assign_responsibility(
        self,
        plan: Plan,
        activity: Optional[Activity] = None,
        work_product: Optional[WorkProduct] = None,
        role: str = "security_analyst",
        responsible_party: Optional[str] = None,
        responsibility_type: str = "owner"
    ) -> Responsibility:
        """
        Assign responsibility for an activity or work product.
        
        Args:
            plan: The plan
            activity: Activity to assign (optional)
            work_product: Work product to assign (optional)
            role: Role required (security_analyst, developer, auditor, etc.)
            responsible_party: Specific user/team (optional, will auto-assign if not provided)
            responsibility_type: Type of responsibility (owner, contributor, reviewer, approver)
        
        Returns:
            Responsibility object
        """
        
        if not activity and not work_product:
            raise ValueError("Either activity or work_product must be provided")
        
        # Auto-assign if not specified
        if not responsible_party:
            responsible_party = self._auto_assign_party(role, activity, work_product)
        
        responsibility = Responsibility(
            plan_id=plan.id,
            activity_id=activity.id if activity else None,
            work_product_id=work_product.id if work_product else None,
            role=role,
            responsible_party=responsible_party,
            responsibility_type=responsibility_type,
            assigned_date=datetime.utcnow(),
            due_date=self._calculate_due_date(activity, work_product),
            status="assigned"
        )
        
        self.db.add(responsibility)
        self.db.commit()
        self.db.refresh(responsibility)
        
        # Update activity/work product
        if activity:
            activity.assigned_to = responsible_party
            activity.responsible_party = responsible_party
        if work_product:
            work_product.assigned_to = responsible_party
        
        self.db.commit()
        
        return responsibility
    
    def assign_responsibilities_for_plan(
        self,
        plan: Plan,
        assignment_strategy: str = "auto"
    ) -> List[Responsibility]:
        """
        Assign responsibilities for all activities and work products in a plan.
        
        Args:
            plan: The plan
            assignment_strategy: "auto" (automatic) or "manual" (requires manual assignment)
        
        Returns:
            List of Responsibility objects
        """
        
        responsibilities = []
        
        # Get all activities
        activities = self.db.query(Activity).filter(Activity.plan_id == plan.id).all()
        
        for activity in activities:
            # Determine role based on activity type
            role = self._determine_role_for_activity(activity)
            
            # Assign responsibility
            responsibility = self.assign_responsibility(
                plan=plan,
                activity=activity,
                role=role,
                responsibility_type="owner"
            )
            responsibilities.append(responsibility)
            
            # Assign work products
            work_products = self.db.query(WorkProduct).filter(
                WorkProduct.activity_id == activity.id
            ).all()
            
            for work_product in work_products:
                wp_role = self._determine_role_for_work_product(work_product)
                wp_responsibility = self.assign_responsibility(
                    plan=plan,
                    work_product=work_product,
                    role=wp_role,
                    responsibility_type="owner"
                )
                responsibilities.append(wp_responsibility)
        
        return responsibilities
    
    def _auto_assign_party(
        self,
        role: str,
        activity: Optional[Activity] = None,
        work_product: Optional[WorkProduct] = None
    ) -> str:
        """Auto-assign a responsible party based on role."""
        
        # Try to find a user with the matching role
        users = self.db.query(User).filter(
            User.is_active == True
        ).all()
        
        # Filter by role
        role_users = [
            u for u in users
            if role in (u.roles or [])
        ]
        
        if role_users:
            # Return first matching user
            return role_users[0].username
        
        # Fallback to role name
        return f"{role}_team"
    
    def _determine_role_for_activity(self, activity: Activity) -> str:
        """Determine appropriate role for an activity."""
        
        activity_type = activity.activity_type.lower() if activity.activity_type else ""
        
        if "scan" in activity_type or "assessment" in activity_type:
            return "security_analyst"
        elif "remediation" in activity_type or "fix" in activity_type:
            return "developer"
        elif "compliance" in activity_type or "audit" in activity_type:
            return "auditor"
        elif "documentation" in activity_type:
            return "technical_writer"
        elif "test" in activity_type:
            return "qa_engineer"
        else:
            return "security_analyst"
    
    def _determine_role_for_work_product(self, work_product: WorkProduct) -> str:
        """Determine appropriate role for a work product."""
        
        wp_type = work_product.work_product_type.lower() if work_product.work_product_type else ""
        
        if "scan" in wp_type or "report" in wp_type:
            return "security_analyst"
        elif "code" in wp_type or "fix" in wp_type:
            return "developer"
        elif "test" in wp_type:
            return "qa_engineer"
        elif "document" in wp_type:
            return "technical_writer"
        else:
            return "security_analyst"
    
    def _calculate_due_date(
        self,
        activity: Optional[Activity] = None,
        work_product: Optional[WorkProduct] = None
    ) -> Optional[datetime]:
        """Calculate due date for responsibility."""
        
        if activity and activity.planned_end_date:
            return activity.planned_end_date
        elif work_product and work_product.due_date:
            return work_product.due_date
        else:
            # Default: 30 days from now
            return datetime.utcnow() + timedelta(days=30)
    
    def get_responsibilities_for_user(
        self,
        username: str,
        plan_id: Optional[str] = None
    ) -> List[Responsibility]:
        """Get all responsibilities for a user."""
        
        query = self.db.query(Responsibility).filter(
            Responsibility.responsible_party == username
        )
        
        if plan_id:
            query = query.filter(Responsibility.plan_id == plan_id)
        
        return query.all()
    
    def get_workload_summary(
        self,
        username: str
    ) -> Dict[str, Any]:
        """Get workload summary for a user."""
        
        responsibilities = self.get_responsibilities_for_user(username)
        
        total_activities = sum(1 for r in responsibilities if r.activity_id)
        total_work_products = sum(1 for r in responsibilities if r.work_product_id)
        
        # Count by status
        assigned = sum(1 for r in responsibilities if r.status == "assigned")
        in_progress = sum(1 for r in responsibilities if r.status == "in_progress")
        completed = sum(1 for r in responsibilities if r.status == "completed")
        overdue = sum(
            1 for r in responsibilities
            if r.due_date and r.due_date < datetime.utcnow() and r.status != "completed"
        )
        
        return {
            "username": username,
            "total_responsibilities": len(responsibilities),
            "activities": total_activities,
            "work_products": total_work_products,
            "assigned": assigned,
            "in_progress": in_progress,
            "completed": completed,
            "overdue": overdue
        }

