import { create } from 'zustand'
import { persist, createJSONStorage } from 'zustand/middleware'

interface User {
  id: string
  username: string
  email: string
  full_name: string
  roles: string[]
  is_active: boolean
}

interface AuthState {
  token: string | null
  user: User | null
  isAuthenticated: boolean
  login: (token: string, user: User) => void
  logout: () => void
  updateUser: (user: User) => void
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      token: null,
      user: null,
      isAuthenticated: false,
      login: (token: string, user: User) => {
        set({ 
          token, 
          user, 
          isAuthenticated: !!token && !!user 
        })
      },
      logout: () => {
        set({ token: null, user: null, isAuthenticated: false })
        // Clear localStorage
        localStorage.removeItem('auth-storage')
      },
      updateUser: (user: User) => {
        set((state) => ({ 
          ...state, 
          user,
          isAuthenticated: !!state.token && !!user
        }))
      },
    }),
    {
      name: 'auth-storage',
      storage: createJSONStorage(() => localStorage),
    }
  )
)

