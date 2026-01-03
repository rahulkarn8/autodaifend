import { apiClient } from './client'

export interface Project {
  id: string
  name: string
  description?: string
  project_type: string
  platform_type: string
  version?: string
  manufacturer?: string
  model?: string
  source_path?: string
  status: string
  git_url?: string
  git_branch?: string
  git_commit?: string
  git_initialized?: string
  created_at: string
  updated_at: string
}

export interface ProjectCreate {
  name: string
  description?: string
  project_type: string
  platform_type: string
  version?: string
  manufacturer?: string
  model?: string
  source_path?: string
  git_url?: string
  git_branch?: string
  git_username?: string
  git_token?: string
  initialize_git?: boolean
}

export const projectsApi = {
  list: async (): Promise<Project[]> => {
    const response = await apiClient.get<Project[]>('/projects')
    return response.data
  },

  get: async (id: string): Promise<Project> => {
    const response = await apiClient.get<Project>(`/projects/${id}`)
    return response.data
  },

  create: async (data: ProjectCreate): Promise<Project> => {
    const response = await apiClient.post<Project>('/projects', data)
    return response.data
  },

  update: async (id: string, data: Partial<ProjectCreate>): Promise<Project> => {
    const response = await apiClient.put<Project>(`/projects/${id}`, data)
    return response.data
  },

  delete: async (id: string): Promise<void> => {
    await apiClient.delete(`/projects/${id}`)
  },
}

