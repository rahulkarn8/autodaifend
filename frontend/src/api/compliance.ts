import { apiClient } from './client'

export interface ComplianceCheck {
  id: string
  project_id: string
  status: 'compliant' | 'non_compliant' | 'partial' | 'not_applicable' | 'pending'
  compliance_score: number
  evidence?: any
  findings?: string[]
  gaps?: string[]
  clause_mapping?: {
    standard: string
    clause_id: string
    clause_title: string
    category: string
  }
  created_at: string
}

export interface ComplianceScorecard {
  project_id: string
  project_name: string
  standards: Record<string, {
    total_requirements: number
    compliant: number
    non_compliant: number
    partial: number
    compliance_percentage: number
    average_score: number
    status: string
  }>
}

export const complianceApi = {
  check: async (projectId: string, standard: string): Promise<ComplianceCheck[]> => {
    const response = await apiClient.post<ComplianceCheck[]>('/compliance/check', null, {
      params: { project_id: projectId, standard },
    })
    return response.data
  },

  getScorecard: async (projectId: string, standards?: string[]): Promise<ComplianceScorecard> => {
    const params = standards ? { standards: standards.join(',') } : {}
    const response = await apiClient.get<ComplianceScorecard>(`/compliance/scorecard/${projectId}`, { params })
    return response.data
  },

  listChecks: async (params?: {
    project_id?: string
    standard?: string
    status?: string
  }): Promise<ComplianceCheck[]> => {
    const response = await apiClient.get<ComplianceCheck[]>('/compliance/checks', { params })
    return response.data
  },

  explain: async (checkId: string): Promise<any> => {
    const response = await apiClient.get(`/compliance/checks/${checkId}/explain`)
    return response.data
  },
}

