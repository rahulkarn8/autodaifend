/**
 * Authentication utility functions
 */

export const checkAuth = (): boolean => {
  try {
    const authData = localStorage.getItem('auth-storage')
    if (!authData) return false
    
    const parsed = JSON.parse(authData)
    const state = parsed.state
    return !!(state?.token && state?.user && state?.isAuthenticated)
  } catch {
    return false
  }
}

export const getStoredToken = (): string | null => {
  try {
    const authData = localStorage.getItem('auth-storage')
    if (!authData) return null
    
    const parsed = JSON.parse(authData)
    return parsed.state?.token || null
  } catch {
    return null
  }
}

