import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Box,
  Typography,
  Button,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  Chip,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  MenuItem,
  CircularProgress,
  Switch,
  FormControlLabel,
  Alert,
  Select,
  FormControl,
  InputLabel,
} from '@mui/material'
import {
  Add as AddIcon,
  Edit as EditIcon,
  Delete as DeleteIcon,
} from '@mui/icons-material'
import { usersApi, User, UserCreate, UserUpdate } from '../api/users'
import { useSnackbar } from 'notistack'

const ROLE_DESCRIPTIONS: Record<string, string> = {
  admin: 'Full system access, user management',
  security_analyst: 'Security analysis, vulnerability assessment',
  tara_analyst: 'Threat Analysis and Risk Assessment specialist',
  penetration_tester: 'Security testing and penetration testing',
  auditor: 'Compliance auditing, report generation',
  compliance_officer: 'ISO 21434, UNECE R155 compliance management',
  remediation_engineer: 'Code fixes, remediation implementation',
  security_architect: 'Security design and architecture',
  viewer: 'Read-only access to reports and dashboards',
  project_manager: 'Project oversight, read access with project management',
}

export default function Users() {
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<User | null>(null)
  const [formData, setFormData] = useState<UserCreate & { password?: string }>({
    username: '',
    email: '',
    password: '',
    full_name: '',
    roles: ['viewer'],
  })

  const { data: users, isLoading } = useQuery({
    queryKey: ['users'],
    queryFn: () => usersApi.list(),
  })

  const { data: availableRoles } = useQuery({
    queryKey: ['availableRoles'],
    queryFn: () => usersApi.getAvailableRoles(),
  })

  const createMutation = useMutation({
    mutationFn: (data: UserCreate) => usersApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      setOpen(false)
      resetForm()
      enqueueSnackbar('User created successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to create user',
        { variant: 'error' }
      )
    },
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: UserUpdate }) =>
      usersApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      setOpen(false)
      setEditing(null)
      resetForm()
      enqueueSnackbar('User updated successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to update user',
        { variant: 'error' }
      )
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => usersApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] })
      enqueueSnackbar('User deleted successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to delete user',
        { variant: 'error' }
      )
    },
  })

  const resetForm = () => {
    setFormData({
      username: '',
      email: '',
      password: '',
      full_name: '',
      roles: ['viewer'],
    })
  }

  const handleOpen = (user?: User) => {
    if (user) {
      setEditing(user)
      setFormData({
        username: user.username,
        email: user.email,
        full_name: user.full_name || '',
        roles: user.roles,
        password: '',
      })
    } else {
      setEditing(null)
      resetForm()
    }
    setOpen(true)
  }

  const handleClose = () => {
    setOpen(false)
    setEditing(null)
    resetForm()
  }

  const handleSubmit = () => {
    if (editing) {
      const updateData: UserUpdate = {
        email: formData.email,
        full_name: formData.full_name,
        roles: formData.roles,
      }
      if (formData.password) {
        updateData.password = formData.password
      }
      updateMutation.mutate({ id: editing.id, data: updateData })
    } else {
      if (!formData.password) {
        enqueueSnackbar('Password is required for new users', { variant: 'error' })
        return
      }
      createMutation.mutate({
        username: formData.username,
        email: formData.email,
        password: formData.password,
        full_name: formData.full_name,
        roles: formData.roles,
      })
    }
  }

  const handleDelete = (user: User) => {
    if (window.confirm(`Are you sure you want to delete user "${user.username}"?`)) {
      deleteMutation.mutate(user.id)
    }
  }

  const getRoleColor = (role: string) => {
    if (role === 'admin') return 'error'
    if (role.includes('analyst') || role.includes('architect')) return 'primary'
    if (role.includes('officer') || role === 'auditor') return 'info'
    if (role.includes('engineer') || role.includes('tester')) return 'warning'
    return 'default'
  }

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  return (
    <Box sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 3 }}>
        <Typography variant="h4" sx={{ fontWeight: 400, color: 'text.primary' }}>User Management</Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={() => handleOpen()}
        >
          Create User
        </Button>
      </Box>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Username</TableCell>
              <TableCell>Email</TableCell>
              <TableCell>Full Name</TableCell>
              <TableCell>Roles</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {users?.map((user) => (
              <TableRow key={user.id}>
                <TableCell>{user.username}</TableCell>
                <TableCell>{user.email}</TableCell>
                <TableCell>{user.full_name || '-'}</TableCell>
                <TableCell>
                  <Box sx={{ display: 'flex', gap: 0.5, flexWrap: 'wrap' }}>
                    {user.roles.map((role) => (
                      <Chip
                        key={role}
                        label={role.replace('_', ' ')}
                        size="small"
                        color={getRoleColor(role) as any}
                      />
                    ))}
                  </Box>
                </TableCell>
                <TableCell>
                  <Chip
                    label={user.is_active ? 'Active' : 'Inactive'}
                    color={user.is_active ? 'success' : 'default'}
                    size="small"
                  />
                </TableCell>
                <TableCell>
                  <IconButton
                    size="small"
                    onClick={() => handleOpen(user)}
                    color="primary"
                  >
                    <EditIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => handleDelete(user)}
                    color="error"
                  >
                    <DeleteIcon />
                  </IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog open={open} onClose={handleClose} maxWidth="md" fullWidth>
        <DialogTitle>
          {editing ? 'Edit User' : 'Create New User'}
        </DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 2 }}>
            {!editing && (
              <TextField
                label="Username"
                value={formData.username}
                onChange={(e) =>
                  setFormData({ ...formData, username: e.target.value })
                }
                required
                fullWidth
              />
            )}
            <TextField
              label="Email"
              type="email"
              value={formData.email}
              onChange={(e) =>
                setFormData({ ...formData, email: e.target.value })
              }
              required
              fullWidth
            />
            <TextField
              label="Full Name"
              value={formData.full_name}
              onChange={(e) =>
                setFormData({ ...formData, full_name: e.target.value })
              }
              fullWidth
            />
            <TextField
              label={editing ? 'New Password (leave empty to keep current)' : 'Password'}
              type="password"
              value={formData.password || ''}
              onChange={(e) =>
                setFormData({ ...formData, password: e.target.value })
              }
              required={!editing}
              fullWidth
            />
            <FormControl fullWidth>
              <InputLabel>Roles</InputLabel>
              <Select
                multiple
                value={formData.roles}
                onChange={(e) =>
                  setFormData({ ...formData, roles: e.target.value as string[] })
                }
                renderValue={(selected) => (
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                    {(selected as string[]).map((role) => (
                      <Chip
                        key={role}
                        label={role.replace('_', ' ')}
                        size="small"
                      />
                    ))}
                  </Box>
                )}
              >
                {availableRoles?.map((role) => (
                  <MenuItem key={role} value={role}>
                    {role.replace('_', ' ').toUpperCase()} - {ROLE_DESCRIPTIONS[role] || 'No description'}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            {editing && (
              <FormControlLabel
                control={
                  <Switch
                    checked={editing.is_active}
                    onChange={(e) => {
                      const updateData: UserUpdate = { is_active: e.target.checked }
                      updateMutation.mutate({ id: editing.id, data: updateData })
                    }}
                  />
                }
                label="Active"
              />
            )}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={handleClose}>Cancel</Button>
          <Button
            onClick={handleSubmit}
            variant="contained"
            disabled={createMutation.isPending || updateMutation.isPending}
          >
            {editing ? 'Update' : 'Create'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

