import { Outlet, useNavigate, useLocation } from 'react-router-dom'
import {
  Box,
  Drawer,
  AppBar,
  Toolbar,
  List,
  Typography,
  Divider,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Avatar,
  Menu,
  MenuItem,
  Chip,
} from '@mui/material'
import {
  Speed as DashboardIcon,
  FolderOpen as ProjectsIcon,
  QrCodeScanner as ScansIcon,
  Dangerous as VulnerabilitiesIcon,
  VerifiedUser as ComplianceIcon,
  GppBad as ThreatsIcon,
  Build as RemediationsIcon,
  Assessment as ReportsIcon,
  History as AuditIcon,
  Gavel as CasesIcon,
  Assignment as PlansIcon,
  Science as QuantumIcon,
  People as UsersIcon,
  Description as DocumentsIcon,
  AccountCircle,
  Logout,
} from '@mui/icons-material'
import { useAuthStore } from '../store/authStore'
import { useState } from 'react'

const drawerWidth = 260

const getMenuItems = (userRoles: string[] = []) => {
  const items = [
    { text: 'Dashboard', icon: <DashboardIcon />, path: '/', roles: [], iconColor: '#3B82F6' },
    { text: 'Projects', icon: <ProjectsIcon />, path: '/projects', roles: [], iconColor: '#10B981' },
    { text: 'Scans', icon: <ScansIcon />, path: '/scans', roles: [], iconColor: '#8B5CF6' },
    { text: 'Vulnerabilities', icon: <VulnerabilitiesIcon />, path: '/vulnerabilities', roles: [], iconColor: '#8B5CF6' },
    { text: 'Compliance', icon: <ComplianceIcon />, path: '/compliance', roles: [], iconColor: '#06B6D4' },
    { text: 'Threats', icon: <ThreatsIcon />, path: '/threats', roles: [], iconColor: '#EC4899' },
    { text: 'Remediations', icon: <RemediationsIcon />, path: '/remediations', roles: [], iconColor: '#0EA5E9' },
    { text: 'Cases', icon: <CasesIcon />, path: '/cases', roles: [], iconColor: '#6366F1' },
    { text: 'Plans', icon: <PlansIcon />, path: '/plans', roles: [], iconColor: '#14B8A6' },
    { text: 'Quantum Crypto', icon: <QuantumIcon />, path: '/quantum-crypto', roles: [], iconColor: '#EC4899' },
    { text: 'Reports', icon: <ReportsIcon />, path: '/reports', roles: [], iconColor: '#0EA5E9' },
    { text: 'Audit Logs', icon: <AuditIcon />, path: '/audit', roles: [], iconColor: '#64748B' },
    { text: 'User Management', icon: <UsersIcon />, path: '/users', roles: ['admin'], iconColor: '#A855F7' },
    { text: 'Documents', icon: <DocumentsIcon />, path: '/documents', roles: [], iconColor: '#84CC16' },
  ]
  
  // Filter menu items based on user roles
  return items.filter(item => {
    if (item.roles.length === 0) return true // Public items
    return item.roles.some(role => userRoles.includes(role))
  })
}

export default function Layout() {
  const navigate = useNavigate()
  const location = useLocation()
  const { user, logout } = useAuthStore()
  const [anchorEl, setAnchorEl] = useState<null | HTMLElement>(null)

  const handleMenuOpen = (event: React.MouseEvent<HTMLElement>) => {
    setAnchorEl(event.currentTarget)
  }

  const handleMenuClose = () => {
    setAnchorEl(null)
  }

  const handleLogout = () => {
    logout()
    navigate('/login')
    handleMenuClose()
  }

  const getRoleColor = (role: string) => {
    const colors: Record<string, 'default' | 'primary' | 'secondary' | 'error' | 'info' | 'success' | 'warning'> = {
      admin: 'error',
      security_analyst: 'primary',
      tara_analyst: 'primary',
      penetration_tester: 'warning',
      auditor: 'info',
      compliance_officer: 'info',
      remediation_engineer: 'warning',
      security_architect: 'primary',
      viewer: 'default',
      project_manager: 'secondary',
    }
    return colors[role] || 'default'
  }

  return (
    <Box sx={{ display: 'flex' }}>
      <AppBar
        position="fixed"
        sx={{ zIndex: (theme) => theme.zIndex.drawer + 1 }}
      >
        <Toolbar>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexGrow: 1 }}>
            <img 
              src="/daifend-logo-full.svg" 
              alt="Daifend" 
              style={{ height: '45px', width: 'auto' }}
              onError={(e) => {
                // Fallback if logo doesn't load
                e.currentTarget.style.display = 'none'
              }}
            />
            <Typography 
              variant="h6" 
              noWrap 
              component="div" 
              sx={{ 
                fontWeight: 400,
                color: '#FFFFFF',
                textShadow: '4px 4px 8px rgba(0, 0, 0, 1), 0 0 16px rgba(0, 0, 0, 0.9), 0 0 24px rgba(0, 0, 0, 0.7)',
              }}
            >
              Auto Daifend
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
            <Typography variant="body2" sx={{ display: { xs: 'none', sm: 'block' } }}>
              {user?.full_name || user?.username}
            </Typography>
            <Avatar
              sx={{ bgcolor: 'secondary.main', cursor: 'pointer' }}
              onClick={handleMenuOpen}
            >
              {user?.username?.charAt(0).toUpperCase() || 'U'}
            </Avatar>
            <Menu
              anchorEl={anchorEl}
              open={Boolean(anchorEl)}
              onClose={handleMenuClose}
            >
              <MenuItem onClick={handleLogout}>
                <ListItemIcon>
                  <Logout fontSize="small" />
                </ListItemIcon>
                Logout
              </MenuItem>
            </Menu>
          </Box>
        </Toolbar>
      </AppBar>
      <Drawer
        variant="permanent"
        sx={{
          width: drawerWidth,
          flexShrink: 0,
          '& .MuiDrawer-paper': {
            width: drawerWidth,
            boxSizing: 'border-box',
            backgroundColor: 'background.default',
          },
        }}
      >
        <Toolbar />
        <Box sx={{ overflow: 'auto', mt: 2 }}>
          <List>
            {getMenuItems(user?.roles || []).map((item) => (
              <ListItem key={item.text} disablePadding>
                <ListItemButton
                  selected={location.pathname === item.path}
                  onClick={() => navigate(item.path)}
                  sx={{
                    color: 'text.secondary',
                    borderRadius: '8px',
                    mx: 1,
                    mb: 0.5,
                    transition: 'all 0.2s ease',
                    '&:hover': {
                      bgcolor: 'rgba(59, 130, 246, 0.08)',
                      color: 'text.primary',
                      '& .MuiListItemIcon-root': {
                        color: item.iconColor,
                        transform: 'scale(1.1)',
                      },
                    },
                    '&.Mui-selected': {
                      bgcolor: 'rgba(59, 130, 246, 0.12)',
                      color: 'text.primary',
                      borderLeft: '3px solid',
                      borderColor: item.iconColor,
                      '&:hover': {
                        bgcolor: 'rgba(59, 130, 246, 0.16)',
                      },
                      '& .MuiListItemIcon-root': {
                        color: item.iconColor,
                      },
                    },
                  }}
                >
                  <ListItemIcon 
                    sx={{ 
                      color: location.pathname === item.path ? item.iconColor : item.iconColor,
                      opacity: location.pathname === item.path ? 1 : 0.8,
                      transition: 'all 0.2s ease',
                    }}
                  >
                    {item.icon}
                  </ListItemIcon>
                  <ListItemText primary={item.text} />
                </ListItemButton>
              </ListItem>
            ))}
          </List>
          <Divider sx={{ my: 2 }} />
          <Box sx={{ px: 2, pb: 2 }}>
            <Typography variant="caption" color="text.secondary" gutterBottom>
              Roles
            </Typography>
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mt: 1 }}>
              {user?.roles?.map((role) => (
                <Chip
                  key={role}
                  label={role.replace('_', ' ')}
                  size="small"
                  color={getRoleColor(role)}
                />
              ))}
            </Box>
          </Box>
        </Box>
      </Drawer>
        <Box
        component="main"
        sx={{
          flexGrow: 1,
          bgcolor: 'background.default',
          p: 4,
          minHeight: '100vh',
          display: 'flex',
          flexDirection: 'column',
        }}
      >
        <Toolbar />
        <Box sx={{ flexGrow: 1 }}>
          <Outlet />
        </Box>
        {/* Footer with Copyright and Trademark */}
        <Box
          component="footer"
          sx={{
            mt: 'auto',
            pt: 4,
            pb: 2,
            borderTop: '1px solid rgba(148, 163, 184, 0.1)',
            textAlign: 'center',
          }}
        >
          <Typography
            variant="caption"
            sx={{
              color: 'text.secondary',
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
              color: 'text.secondary',
              fontSize: '0.7rem',
              display: 'block',
            }}
          >
            Auto Daifend™ and Daifend™ are trademarks of Daifend AI Corp.
          </Typography>
        </Box>
      </Box>
    </Box>
  )
}

