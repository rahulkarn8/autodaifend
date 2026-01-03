import { apiClient } from './client'

export interface Scan {
  id: string
  project_id: string
  scan_type: string
  status: string
  started_at?: string
  completed_at?: string
  scanner_version?: string
  error_message?: string
  created_at: string
}

export interface ScanResult {
  id: string
  scan_id: string
  rule_id: string
  rule_name: string
  severity: string
  file_path?: string
  line_number?: string
  message: string
}

export interface ScanCreate {
  project_id: string
  scan_type: string
  configuration?: Record<string, any>
}

export const scansApi = {
  list: async (projectId?: string): Promise<Scan[]> => {
    const params = projectId ? { project_id: projectId } : {}
    const response = await apiClient.get<Scan[]>('/scans', { params })
    return response.data
  },

  get: async (id: string): Promise<Scan> => {
    const response = await apiClient.get<Scan>(`/scans/${id}`)
    return response.data
  },

  create: async (data: ScanCreate): Promise<Scan> => {
    const response = await apiClient.post<Scan>('/scans', data)
    return response.data
  },

  getResults: async (id: string): Promise<ScanResult[]> => {
    const response = await apiClient.get<ScanResult[]>(`/scans/${id}/results`)
    return response.data
  },

  delete: async (id: string): Promise<void> => {
    await apiClient.delete(`/scans/${id}`)
  },
}

