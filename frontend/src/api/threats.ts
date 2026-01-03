import { apiClient } from './client'

export interface Threat {
  id: string
  project_id: string
  project_name?: string
  title: string
  description: string
  threat_level: 'critical' | 'high' | 'medium' | 'low'
  status: string
  damage_scenario?: string
  attack_path?: string
  risk_score?: number
  affected_components?: string[]
  attack_vector?: string
  attacker_profile?: string
  ai_explanation?: string
  mitigation_strategies?: string[]
  created_at: string
}

export const threatsApi = {
  analyze: async (projectId: string): Promise<Threat[]> => {
    const response = await apiClient.post<Threat[]>('/threats/analyze', null, {
      params: { project_id: projectId },
    })
    return response.data
  },

  list: async (params?: {
    project_id?: string
    threat_level?: string
  }): Promise<Threat[]> => {
    const response = await apiClient.get<Threat[]>('/threats', { params })
    return response.data
  },

  get: async (id: string): Promise<Threat> => {
    const response = await apiClient.get<Threat>(`/threats/${id}`)
    return response.data
  },

  explain: async (id: string): Promise<any> => {
    const response = await apiClient.get(`/threats/${id}/explain`)
    return response.data
  },

  getGlobalThreats: async (params?: {
    limit?: number
    severity?: string
    category?: string
    force_refresh?: boolean
  }): Promise<{
    threats: GlobalThreat[]
    total: number
    fetched_at: string
    source: string
    is_real_data?: boolean
  }> => {
    const response = await apiClient.get<{
      threats: GlobalThreat[]
      total: number
      fetched_at: string
      source: string
      is_real_data?: boolean
    }>('/threats/global/latest', { params })
    return response.data
  },
}

export interface GlobalThreat {
  id: string
  title: string
  description: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  cvss_score?: number
  published_date: string
  source: string
  affected_components?: string[]
  attack_vector?: string
  cwe_id?: string
  affected_vendors?: string[]
  relevance?: string
  category?: string
}

