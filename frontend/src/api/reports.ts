import { apiClient } from './client'

export const reportsApi = {
  generateComprehensive: async (projectId: string, includeHeatmap: boolean = true, includeScorecard: boolean = true): Promise<Blob> => {
    const response = await apiClient.get(`/reports/comprehensive/${projectId}`, {
      params: { include_heatmap: includeHeatmap, include_scorecard: includeScorecard },
      responseType: 'blob',
    })
    return response.data
  },

  generateHeatmap: async (projectId: string, format: string = 'png'): Promise<Blob> => {
    const response = await apiClient.get(`/reports/heatmap/${projectId}`, {
      params: { output_format: format },
      responseType: 'blob',
    })
    return response.data
  },

  getScorecard: async (projectId: string, standards?: string[]): Promise<any> => {
    const params = standards ? { standards: standards.join(',') } : {}
    const response = await apiClient.get(`/reports/scorecard/${projectId}`, { params })
    return response.data
  },

  generateComplianceReport: async (
    projectId: string,
    standard: string,
    format: 'pdf' | 'xlsx' = 'pdf'
  ): Promise<Blob> => {
    const response = await apiClient.get(`/reports/compliance/${projectId}`, {
      params: { standard, format },
      responseType: 'blob',
    })
    return response.data
  },

  generateAllComplianceReports: async (
    projectId: string,
    format: 'pdf' | 'xlsx' = 'pdf'
  ): Promise<Blob> => {
    const response = await apiClient.get(`/reports/compliance/all/${projectId}`, {
      params: { format },
      responseType: 'blob',
    })
    return response.data
  },
}

