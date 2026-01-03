import { apiClient as api } from './client'

export interface User {
  id: string
  username: string
  email: string
  full_name: string | null
  roles: string[]
  is_active: boolean
  is_superuser: boolean
  created_at: string
  updated_at: string
}

export interface UserCreate {
  username: string
  email: string
  password: string
  full_name: string
  roles: string[]
}

export interface UserUpdate {
  email?: string
  full_name?: string
  roles?: string[]
  is_active?: boolean
  password?: string
}

export const usersApi = {
  list: async (): Promise<User[]> => {
    const response = await api.get('/users')
    return response.data
  },

  get: async (id: string): Promise<User> => {
    const response = await api.get(`/users/${id}`)
    return response.data
  },

  create: async (data: UserCreate): Promise<User> => {
    const response = await api.post('/auth/register', data)
    return response.data
  },

  update: async (id: string, data: UserUpdate): Promise<User> => {
    const response = await api.put(`/users/${id}`, data)
    return response.data
  },

  delete: async (id: string): Promise<void> => {
    await api.delete(`/users/${id}`)
  },

  getAvailableRoles: async (): Promise<string[]> => {
    const response = await api.get('/users/roles/available')
    return response.data
  },
}

