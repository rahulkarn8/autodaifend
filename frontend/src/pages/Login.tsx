import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Container,
  Box,
  Card,
  CardContent,
  TextField,
  Button,
  Typography,
  Alert,
} from '@mui/material'
import { Security as SecurityIcon } from '@mui/icons-material'
import { useAuthStore } from '../store/authStore'
import { authApi } from '../api/auth'
import { useSnackbar } from 'notistack'

export default function Login() {
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const { login, isAuthenticated, token } = useAuthStore()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  // Redirect if already authenticated
  useEffect(() => {
    if (isAuthenticated && token) {
      navigate('/', { replace: true })
    }
  }, [isAuthenticated, token, navigate])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      const { access_token } = await authApi.login({ username, password })
      
      // Set token temporarily to make authenticated request
      const tempUser = {
        id: '',
        username: username,
        email: '',
        full_name: '',
        roles: ['admin'],
        is_active: true,
      }
      useAuthStore.getState().login(access_token, tempUser)
      
      // Get full user details
      let user = tempUser
      try {
        user = await authApi.getCurrentUser()
      } catch (userErr: any) {
        console.warn('Could not fetch user details, using basic info:', userErr)
      }
      
      // Set final user data with token
      login(access_token, user)
      
      enqueueSnackbar('Login successful', { variant: 'success' })
      
      // Force navigation after state update
      setTimeout(() => {
        navigate('/', { replace: true })
      }, 50)
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Login failed')
      enqueueSnackbar('Login failed', { variant: 'error' })
    } finally {
      setLoading(false)
    }
  }

  return (
    <Box
      sx={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        backgroundColor: '#0F172A',
        position: 'relative',
        overflow: 'hidden',
      }}
    >
      <Container maxWidth="sm" sx={{ position: 'relative', zIndex: 1 }}>
        <Card sx={{ width: '100%', backdropFilter: 'blur(10px)' }}>
          <CardContent sx={{ p: 4 }}>
            <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', mb: 3 }}>
              <img 
                src="/daifend-logo-full.svg" 
                alt="Daifend" 
                style={{ height: '100px', width: 'auto', marginBottom: '24px' }}
                onError={(e) => {
                  e.currentTarget.style.display = 'none'
                }}
              />
              <Typography 
                variant="h4" 
                component="h1" 
                gutterBottom 
                sx={{ 
                  fontWeight: 400,
                  color: '#FFFFFF',
                  textShadow: '4px 4px 8px rgba(0, 0, 0, 1), 0 0 16px rgba(0, 0, 0, 0.9), 0 0 24px rgba(0, 0, 0, 0.7)',
                }}
              >
                Auto Daifend
              </Typography>
              <Typography variant="body2" color="text.secondary">
                Automotive Cybersecurity Platform
              </Typography>
            </Box>

            {error && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {error}
              </Alert>
            )}

            <Box component="form" onSubmit={handleSubmit}>
              <TextField
                fullWidth
                label="Username"
                variant="outlined"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                margin="normal"
                required
                autoFocus
              />
              <TextField
                fullWidth
                label="Password"
                type="password"
                variant="outlined"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                margin="normal"
                required
              />
              <Button
                type="submit"
                fullWidth
                variant="contained"
                sx={{ mt: 3, mb: 2, py: 1.5 }}
                disabled={loading}
              >
                {loading ? 'Logging in...' : 'Login'}
              </Button>
            </Box>

            <Typography variant="caption" color="text.secondary" align="center" display="block" sx={{ mt: 2 }}>
              Default credentials: admin / password (change in production)
            </Typography>
          </CardContent>
        </Card>
        
        {/* Footer with Copyright and Trademark */}
        <Box
          component="footer"
          sx={{
            mt: 4,
            textAlign: 'center',
            py: 2,
          }}
        >
          <Typography
            variant="caption"
            sx={{
              color: 'rgba(255, 255, 255, 0.6)',
              fontSize: '0.75rem',
              display: 'block',
              mb: 0.5,
            }}
          >
            © {new Date().getFullYear()} Daifend AI Corp. All rights reserved.
          </Typography>
          <Typography
            variant="caption"
            sx={{
              color: 'rgba(255, 255, 255, 0.5)',
              fontSize: '0.7rem',
              display: 'block',
            }}
          >
            Auto Daifend™ and Daifend™ are trademarks of Daifend AI Corp.
          </Typography>
        </Box>
      </Container>
    </Box>
  )
}

