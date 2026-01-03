import { apiClient as api } from './client'

export interface Document {
  id: string
  title: string
  description: string | null
  document_type: string
  status: string
  file_name: string
  file_size: string | null
  mime_type: string | null
  project_id: string | null
  standard: string | null
  clause_id: string | null
  clause_title: string | null
  version: string
  tags: string[] | null
  uploaded_by: string | null
  is_public: boolean
  created_at: string
  updated_at: string
}

export interface DocumentCreate {
  title: string
  description?: string
  document_type: string
  project_id?: string
  standard?: string
  clause_id?: string
  clause_title?: string
  version?: string
  tags?: string[]
  is_public?: boolean
}

export interface DocumentUpdate {
  title?: string
  description?: string
  document_type?: string
  status?: string
  standard?: string
  clause_id?: string
  clause_title?: string
  version?: string
  tags?: string[]
  is_public?: boolean
}

export const documentsApi = {
  list: async (params?: {
    project_id?: string
    standard?: string
    document_type?: string
    status?: string
    clause_id?: string
  }): Promise<Document[]> => {
    const response = await api.get('/documents', { params })
    return response.data
  },

  get: async (id: string): Promise<Document> => {
    const response = await api.get(`/documents/${id}`)
    return response.data
  },

  upload: async (file: File, data: DocumentCreate): Promise<Document> => {
    const formData = new FormData()
    formData.append('file', file)
    formData.append('title', data.title)
    if (data.description) formData.append('description', data.description)
    formData.append('document_type', data.document_type)
    if (data.project_id) formData.append('project_id', data.project_id)
    if (data.standard) formData.append('standard', data.standard)
    if (data.clause_id) formData.append('clause_id', data.clause_id)
    if (data.clause_title) formData.append('clause_title', data.clause_title)
    if (data.version) formData.append('version', data.version)
    if (data.tags) formData.append('tags', JSON.stringify(data.tags))
    formData.append('is_public', String(data.is_public || false))

    const response = await api.post('/documents', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    })
    return response.data
  },

  download: async (id: string): Promise<Blob> => {
    const response = await api.get(`/documents/${id}/download`, {
      responseType: 'blob',
    })
    return response.data
  },

  update: async (id: string, data: DocumentUpdate): Promise<Document> => {
    const response = await api.put(`/documents/${id}`, data)
    return response.data
  },

  delete: async (id: string): Promise<void> => {
    await api.delete(`/documents/${id}`)
  },

  getByClause: async (standard: string, clauseId: string): Promise<Document[]> => {
    const response = await api.get(`/documents/standards/${standard}/clauses/${clauseId}`)
    return response.data
  },
}

