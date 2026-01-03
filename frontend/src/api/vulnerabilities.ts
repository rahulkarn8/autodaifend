import { apiClient } from './client'

export interface Vulnerability {
  id: string
  project_id: string
  project_name?: string
  scan_id?: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  status: string
  cvss_score?: number
  cwe_id?: string
  cve_id?: string
  file_path?: string
  line_number?: string
  component?: string
  attack_scenario?: string
  impact?: string
  created_at: string
}

export interface VulnerabilityExplanation {
  vulnerability_id: string
  title: string
  severity: string
  plain_english_explanation: string
  attack_scenario?: string
  compliance_impact?: {
    affected_standards: string[]
    compliance_risk: string
    explanation: string
  }
  risk_score: number
}

export const vulnerabilitiesApi = {
  list: async (params?: {
    project_id?: string
    severity?: string
    status?: string
  }): Promise<Vulnerability[]> => {
    const response = await apiClient.get<Vulnerability[]>('/vulnerabilities', { params })
    return response.data
  },

  get: async (id: string): Promise<Vulnerability> => {
    const response = await apiClient.get<Vulnerability>(`/vulnerabilities/${id}`)
    return response.data
  },

  explain: async (id: string): Promise<VulnerabilityExplanation> => {
    const response = await apiClient.get<VulnerabilityExplanation>(`/vulnerabilities/${id}/explain`)
    return response.data
  },

  update: async (id: string, data: Partial<Vulnerability>): Promise<Vulnerability> => {
    const response = await apiClient.put<Vulnerability>(`/vulnerabilities/${id}`, data)
    return response.data
  },
}

