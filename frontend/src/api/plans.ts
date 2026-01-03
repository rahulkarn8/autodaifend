/** API client for Cybersecurity Plan Generator endpoints. */
import { apiClient as api } from './client';

export interface Plan {
  id: string;
  project_id: string;
  title: string;
  description?: string;
  plan_type?: string;
  status: string;
  target_standard?: string;
  target_clause?: string;
  scope?: string;
  start_date?: string;
  end_date?: string;
  estimated_duration_days?: number;
  progress_percentage: number;
  activities_count: number;
  completed_activities_count: number;
  work_products_count: number;
  completed_work_products_count: number;
  created_at: string;
  created_by?: string;
}

export interface PlanCreate {
  project_id: string;
  title: string;
  description?: string;
  plan_type?: string;
  target_standard?: string;
  target_clause?: string;
  start_date?: string;
}

export interface Activity {
  id: string;
  plan_id: string;
  title: string;
  description?: string;
  activity_type?: string;
  relevance_level: string;
  priority?: string;
  is_mandatory: boolean;
  status: string;
  planned_start_date?: string;
  planned_end_date?: string;
  actual_start_date?: string;
  actual_end_date?: string;
  estimated_hours?: number;
  assigned_to?: string;
  responsible_party?: string;
}

export interface WorkProduct {
  id: string;
  plan_id: string;
  activity_id?: string;
  title: string;
  description?: string;
  work_product_type?: string;
  status: string;
  progress_percentage: number;
  due_date?: string;
  completed_date?: string;
  assigned_to?: string;
  quality_score?: number;
  compliance_score?: number;
}

export interface PlanSummary {
  plan_id: string;
  title: string;
  status: string;
  progress_percentage: number;
  start_date?: string;
  end_date?: string;
  estimated_duration_days?: number;
  activities: {
    total: number;
    completed: number;
    in_progress: number;
    planned: number;
    by_relevance: {
      critical: number;
      high: number;
      medium: number;
      low: number;
    };
  };
  work_products: {
    total: number;
    by_status: Record<string, number>;
    by_type: Record<string, number>;
    completed: number;
    in_progress: number;
    not_started: number;
    average_progress: number;
  };
  critical_path: string[];
  created_by?: string;
  created_at?: string;
}

export interface Responsibility {
  id: string;
  plan_id: string;
  activity_id?: string;
  work_product_id?: string;
  role: string;
  responsible_party: string;
  responsibility_type: string;
  status: string;
  assigned_date?: string;
  due_date?: string;
  completed_date?: string;
}

export interface WorkloadSummary {
  username: string;
  total_responsibilities: number;
  activities: number;
  work_products: number;
  assigned: number;
  in_progress: number;
  completed: number;
  overdue: number;
}

export const plansApi = {
  /** List all plans, optionally filtered by project or status. */
  list: async (projectId?: string, status?: string): Promise<Plan[]> => {
    const params = new URLSearchParams();
    if (projectId) params.append('project_id', projectId);
    if (status) params.append('status', status);
    const response = await api.get(`/plans?${params.toString()}`);
    return response.data;
  },

  /** Get a plan with full details. */
  get: async (planId: string): Promise<PlanSummary> => {
    const response = await api.get(`/plans/${planId}`);
    return response.data;
  },

  /** Create a new plan. */
  create: async (data: PlanCreate): Promise<Plan> => {
    const response = await api.post('/plans', data);
    return response.data;
  },

  /** Generate a compliance-focused plan. */
  generateCompliancePlan: async (
    projectId: string,
    standard: string,
    clauseId?: string
  ): Promise<Plan> => {
    const params = new URLSearchParams();
    params.append('project_id', projectId);
    params.append('standard', standard);
    if (clauseId) params.append('clause_id', clauseId);
    const response = await api.post(`/plans/from-compliance?${params.toString()}`);
    return response.data;
  },

  /** Generate a remediation-focused plan. */
  generateRemediationPlan: async (
    projectId: string,
    vulnerabilityIds?: string[]
  ): Promise<Plan> => {
    const response = await api.post('/plans/from-remediation', {
      project_id: projectId,
      vulnerability_ids: vulnerabilityIds,
    });
    return response.data;
  },

  /** List activities for a plan. */
  listActivities: async (planId: string, status?: string): Promise<Activity[]> => {
    const params = new URLSearchParams();
    if (status) params.append('status', status);
    const response = await api.get(`/plans/${planId}/activities?${params.toString()}`);
    return response.data;
  },

  /** List work products for a plan. */
  listWorkProducts: async (planId: string, status?: string): Promise<WorkProduct[]> => {
    const params = new URLSearchParams();
    if (status) params.append('status', status);
    const response = await api.get(`/plans/${planId}/work-products?${params.toString()}`);
    return response.data;
  },

  /** Get work product summary for a plan. */
  getWorkProductSummary: async (planId: string): Promise<any> => {
    const response = await api.get(`/plans/${planId}/work-products/summary`);
    return response.data;
  },

  /** Link a work product to a scan. */
  linkWorkProductToScan: async (
    planId: string,
    workProductId: string,
    scanId: string
  ): Promise<void> => {
    await api.post(`/plans/${planId}/work-products/${workProductId}/link-scan?scan_id=${scanId}`);
  },

  /** Update work product progress. */
  updateWorkProductProgress: async (
    planId: string,
    workProductId: string,
    progressPercentage: number,
    status?: string
  ): Promise<void> => {
    await api.post(`/plans/${planId}/work-products/${workProductId}/update-progress`, null, {
      params: {
        progress_percentage: progressPercentage,
        status: status,
      },
    });
  },

  /** List responsibilities for a plan. */
  listResponsibilities: async (planId: string): Promise<Responsibility[]> => {
    const response = await api.get(`/plans/${planId}/responsibilities`);
    return response.data;
  },

  /** Get workload summary for a user. */
  getWorkload: async (username: string): Promise<WorkloadSummary> => {
    const response = await api.get(`/plans/workload/${username}`);
    return response.data;
  },

  /** Update plan status. */
  updateStatus: async (planId: string, status: string): Promise<Plan> => {
    const response = await api.patch(`/plans/${planId}/status`, null, {
      params: { new_status: status },
    });
    return response.data;
  },

  /** Manually trigger plan progress update. */
  updateProgress: async (planId: string): Promise<void> => {
    await api.post(`/plans/${planId}/update-progress`);
  },
};

