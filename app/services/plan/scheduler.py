"""Activity Planning & Scheduling for Cybersecurity Plans."""
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from app.models.plan import Activity, ActivityStatus, Plan


class PlanScheduler:
    """
    Plans and schedules activities for cybersecurity plans.
    
    Features:
    - Dependency resolution
    - Critical path calculation
    - Resource allocation
    - Timeline optimization
    """
    
    def __init__(self, db: Session):
        self.db = db
    
    def schedule_activities(
        self,
        plan: Plan,
        activities: List[Dict[str, Any]],
        start_date: Optional[datetime] = None
    ) -> List[Activity]:
        """
        Schedule activities for a plan.
        
        Args:
            plan: The cybersecurity plan
            activities: List of activity definitions
            start_date: Start date for the plan (defaults to now)
        
        Returns:
            List of scheduled Activity objects
        """
        
        if not start_date:
            start_date = datetime.utcnow()
        
        scheduled_activities = []
        current_date = start_date
        
        # Sort activities by priority and dependencies
        sorted_activities = self._sort_activities_by_dependencies(activities)
        
        # Track activity IDs for dependency resolution
        activity_id_map = {}
        
        for activity_def in sorted_activities:
            # Calculate dates based on dependencies
            planned_start, planned_end = self._calculate_activity_dates(
                activity_def,
                current_date,
                scheduled_activities,
                activity_id_map
            )
            
            # Create activity
            activity = Activity(
                plan_id=plan.id,
                title=activity_def["title"],
                description=activity_def.get("description"),
                activity_type=activity_def.get("activity_type", "general"),
                relevance_level=activity_def.get("relevance_level"),
                priority=activity_def.get("priority", "medium"),
                is_mandatory=activity_def.get("is_mandatory", True),
                status=ActivityStatus.PLANNED,
                planned_start_date=planned_start,
                planned_end_date=planned_end,
                estimated_hours=activity_def.get("estimated_hours", 8.0),
                compliance_clauses=activity_def.get("compliance_clauses", []),
                standard_references=activity_def.get("standard_references", []),
                assigned_to=activity_def.get("assigned_to"),
                responsible_party=activity_def.get("responsible_party"),
                activity_metadata=activity_def.get("metadata", {})
            )
            
            self.db.add(activity)
            self.db.flush()  # Get the ID
            
            # Store for dependency tracking
            activity_id_map[activity_def.get("id") or len(scheduled_activities)] = activity.id
            
            scheduled_activities.append(activity)
            
            # Update current date for next activity
            if planned_end:
                current_date = max(current_date, planned_end)
        
        self.db.commit()
        
        # Update dependencies
        self._update_activity_dependencies(scheduled_activities, activities, activity_id_map)
        self.db.commit()
        
        return scheduled_activities
    
    def _sort_activities_by_dependencies(
        self,
        activities: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Sort activities considering dependencies."""
        
        # Create dependency graph
        dependency_graph = {}
        for i, activity in enumerate(activities):
            activity_id = activity.get("id") or i
            dependencies = activity.get("depends_on", [])
            dependency_graph[activity_id] = dependencies
        
        # Topological sort
        sorted_list = []
        visited = set()
        visiting = set()
        
        def visit(activity_id: int):
            if activity_id in visiting:
                # Circular dependency - break it
                return
            if activity_id in visited:
                return
            
            visiting.add(activity_id)
            
            # Visit dependencies first
            for dep_id in dependency_graph.get(activity_id, []):
                visit(dep_id)
            
            visiting.remove(activity_id)
            visited.add(activity_id)
            
            # Add to sorted list
            if activity_id < len(activities):
                sorted_list.append(activities[activity_id])
        
        # Visit all activities
        for i in range(len(activities)):
            visit(i)
        
        # Add any remaining activities
        for i, activity in enumerate(activities):
            if i not in visited:
                sorted_list.append(activity)
        
        return sorted_list
    
    def _calculate_activity_dates(
        self,
        activity_def: Dict[str, Any],
        current_date: datetime,
        scheduled_activities: List[Activity],
        activity_id_map: Dict[int, str]
    ) -> tuple:
        """Calculate planned start and end dates for an activity."""
        
        # Check dependencies
        dependencies = activity_def.get("depends_on", [])
        if dependencies:
            # Start after all dependencies complete
            latest_end = current_date
            for dep_id in dependencies:
                if dep_id in activity_id_map:
                    dep_activity = next(
                        (a for a in scheduled_activities if a.id == activity_id_map[dep_id]),
                        None
                    )
                    if dep_activity and dep_activity.planned_end_date:
                        latest_end = max(latest_end, dep_activity.planned_end_date)
            planned_start = latest_end
        else:
            planned_start = current_date
        
        # Calculate end date based on estimated hours
        estimated_hours = activity_def.get("estimated_hours", 8.0)
        # Assume 8 hours per working day
        working_days = max(1, int(estimated_hours / 8.0))
        planned_end = planned_start + timedelta(days=working_days)
        
        return planned_start, planned_end
    
    def _update_activity_dependencies(
        self,
        scheduled_activities: List[Activity],
        activity_defs: List[Dict[str, Any]],
        activity_id_map: Dict[int, str]
    ):
        """Update activity dependencies after creation."""
        
        for i, activity_def in enumerate(activity_defs):
            activity_id = activity_def.get("id") or i
            if activity_id in activity_id_map:
                activity = next(
                    (a for a in scheduled_activities if a.id == activity_id_map[activity_id]),
                    None
                )
                if activity:
                    dependencies = activity_def.get("depends_on", [])
                    if dependencies:
                        # Convert dependency IDs to activity IDs
                        depends_on_ids = [
                            str(activity_id_map.get(dep_id))
                            for dep_id in dependencies
                            if dep_id in activity_id_map
                        ]
                        activity.depends_on_activities = depends_on_ids
                        
                        # Update blocking activities
                        for dep_id in dependencies:
                            if dep_id in activity_id_map:
                                dep_activity = next(
                                    (a for a in scheduled_activities if a.id == activity_id_map[dep_id]),
                                    None
                                )
                                if dep_activity:
                                    blocking = dep_activity.blocking_activities or []
                                    if str(activity.id) not in blocking:
                                        blocking.append(str(activity.id))
                                    dep_activity.blocking_activities = blocking
    
    def calculate_critical_path(self, plan: Plan) -> List[str]:
        """Calculate critical path for a plan."""
        
        activities = self.db.query(Activity).filter(
            Activity.plan_id == plan.id
        ).all()
        
        if not activities:
            return []
        
        # Build dependency graph
        activity_map = {str(a.id): a for a in activities}
        dependencies = {}
        for activity in activities:
            deps = activity.depends_on_activities or []
            dependencies[str(activity.id)] = [
                dep for dep in deps if dep in activity_map
            ]
        
        # Calculate longest path (critical path)
        def longest_path(activity_id: str, visited: set) -> tuple[float, List[str]]:
            if activity_id in visited:
                return 0.0, []
            
            visited.add(activity_id)
            activity = activity_map[activity_id]
            
            max_path_length = activity.estimated_hours or 8.0
            max_path = [activity_id]
            
            # Check dependencies
            for dep_id in dependencies.get(activity_id, []):
                path_length, path = longest_path(dep_id, visited.copy())
                total_length = path_length + (activity.estimated_hours or 8.0)
                if total_length > max_path_length:
                    max_path_length = total_length
                    max_path = path + [activity_id]
            
            return max_path_length, max_path
        
        # Find activity with longest path
        max_length = 0.0
        critical_path = []
        
        for activity in activities:
            path_length, path = longest_path(str(activity.id), set())
            if path_length > max_length:
                max_length = path_length
                critical_path = path
        
        return critical_path
    
    def update_plan_timeline(self, plan: Plan):
        """Update plan timeline based on activity schedules."""
        
        activities = self.db.query(Activity).filter(
            Activity.plan_id == plan.id
        ).all()
        
        if not activities:
            return
        
        # Find earliest start and latest end
        start_dates = [a.planned_start_date for a in activities if a.planned_start_date]
        end_dates = [a.planned_end_date for a in activities if a.planned_end_date]
        
        if start_dates:
            plan.start_date = min(start_dates)
        if end_dates:
            plan.end_date = max(end_dates)
        
        # Calculate duration
        if plan.start_date and plan.end_date:
            duration = (plan.end_date - plan.start_date).days
            plan.estimated_duration_days = duration
        
        self.db.commit()

