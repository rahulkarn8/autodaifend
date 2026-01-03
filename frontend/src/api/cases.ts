/** Case Builder API client */
import { apiClient } from './client';

export interface Case {
  id: string;
  project_id: string;
  title: string;
  description?: string;
  case_type?: string;
  status: string;
  target_standard?: string;
  target_clause?: string;
  case_scope?: string;
  suppliers?: Array<{
    supplier_id: string;
    supplier_name: string;
    evidence_count: number;
  }>;
  work_products?: Array<{
    type: string;
    id: string;
  }>;
  created_at: string;
  updated_at: string;
  created_by?: string;
}

export interface CaseCreate {
  project_id: string;
  title: string;
  description?: string;
  case_type?: string;
  target_standard?: string;
  target_clause?: string;
  case_scope?: string;
}

export interface CaseStructure {
  case_id: string;
  case_title: string;
  case_description?: string;
  case_type?: string;
  status: string;
  target_standard?: string;
  target_clause?: string;
  case_scope?: string;
  suppliers?: Array<any>;
  supplier_evidence_map?: Record<string, any>;
  work_products?: Array<any>;
  argumentation_tree?: {
    root_claim?: {
      argument_id: string;
      claim: string;
      argument_strength: string;
      confidence_level: string;
      work_product_links?: Array<any>;
      child_arguments?: Array<any>;
    };
    argument_count: number;
    evidence_count: number;
    work_product_count: number;
  };
  stitches?: Array<any>;
}

export interface WorkProductLink {
  work_product_type: string;
  work_product_id: string;
  argument_id?: string;
  link_type?: string;
  evidence_extract?: string;
  relevance?: string;
  supplier_id?: string;
}

export interface SupplierEvidence {
  supplier_id: string;
  supplier_name: string;
  evidence: Array<{
    work_product_type: string;
    work_product_id: string;
    evidence_extract?: string;
    relevance?: string;
  }>;
}

export const casesApi = {
  /** List all cases */
  list: async (projectId?: string, status?: string): Promise<Case[]> => {
    const params = new URLSearchParams();
    if (projectId) params.append('project_id', projectId);
    if (status) params.append('status', status);
    
    const query = params.toString();
    const response = await apiClient.get(`/cases${query ? `?${query}` : ''}`);
    return response.data;
  },

  /** Get a case by ID */
  get: async (caseId: string): Promise<CaseStructure> => {
    const response = await apiClient.get(`/cases/${caseId}`);
    return response.data;
  },

  /** Create a new case */
  create: async (data: CaseCreate): Promise<Case> => {
    const response = await apiClient.post('/cases', data);
    return response.data;
  },

  /** Build case from compliance */
  buildFromCompliance: async (
    projectId: string,
    caseTitle: string,
    standard: string,
    clauseId?: string
  ): Promise<Case> => {
    const params = new URLSearchParams();
    params.append('project_id', projectId);
    params.append('case_title', caseTitle);
    params.append('standard', standard);
    if (clauseId) params.append('clause_id', clauseId);
    
    const response = await apiClient.post(`/cases/from-compliance?${params.toString()}`);
    return response.data;
  },

  /** Link work product to case */
  linkWorkProduct: async (caseId: string, link: WorkProductLink): Promise<any> => {
    const response = await apiClient.post(`/cases/${caseId}/link-work-product`, link);
    return response.data;
  },

  /** Add supplier evidence */
  addSupplierEvidence: async (
    caseId: string,
    supplierId: string,
    supplierName: string,
    evidence: Array<any>
  ): Promise<any> => {
    const response = await apiClient.post(
      `/cases/${caseId}/add-supplier-evidence?supplier_id=${supplierId}&supplier_name=${encodeURIComponent(supplierName)}`,
      { evidence }
    );
    return response.data;
  },

  /** Stitch suppliers */
  stitchSuppliers: async (caseId: string, supplierCases: Array<SupplierEvidence>): Promise<any> => {
    const response = await apiClient.post(`/cases/${caseId}/stitch-suppliers`, {
      supplier_cases: supplierCases
    });
    return response.data;
  },

  /** Export case */
  export: async (caseId: string, format: string = 'json'): Promise<any> => {
    const response = await apiClient.get(`/cases/${caseId}/export?format=${format}`);
    return response.data;
  },

  /** Update case status */
  updateStatus: async (caseId: string, newStatus: string): Promise<any> => {
    const response = await apiClient.patch(`/cases/${caseId}/status?new_status=${newStatus}`);
    return response.data;
  },

  /** Delete case */
  delete: async (caseId: string): Promise<void> => {
    await apiClient.delete(`/cases/${caseId}`);
  },
};

