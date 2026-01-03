import { apiClient } from './client'

export interface Remediation {
  id: string
  vulnerability_id: string
  remediation_type: string
  status: string
  generated_code?: string
  original_code?: string
  code_diff?: string
  policy_changes?: any
  configuration_changes?: any
  ota_strategy?: any
  isolation_strategy?: any
  verification_passed?: boolean
  verification_notes?: string
  auto_generated: boolean
  created_at: string
}

export const remediationsApi = {
  generate: async (vulnerabilityId: string, remediationType?: string): Promise<Remediation> => {
    const params = remediationType ? { remediation_type: remediationType } : {}
    const response = await apiClient.post<Remediation>(
      `/remediations/generate/${vulnerabilityId}`,
      null,
      { params }
    )
    return response.data
  },

  batchGenerate: async (vulnerabilityIds: string[]): Promise<{ generated: number; remediations: Remediation[] }> => {
    const response = await apiClient.post('/remediations/batch-generate', { vulnerability_ids: vulnerabilityIds })
    return response.data
  },

  apply: async (remediationId: string, autoVerify: boolean = true): Promise<Remediation> => {
    const response = await apiClient.post<Remediation>(
      `/remediations/${remediationId}/apply`,
      { auto_verify: autoVerify }
    )
    return response.data
  },

  list: async (params?: {
    vulnerability_id?: string
    status?: string
  }): Promise<Remediation[]> => {
    const response = await apiClient.get<Remediation[]>('/remediations', { params })
    return response.data
  },

  get: async (id: string): Promise<Remediation> => {
    const response = await apiClient.get<Remediation>(`/remediations/${id}`)
    return response.data
  },
}

