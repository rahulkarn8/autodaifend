import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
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
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  MenuItem,
  CircularProgress,
} from '@mui/material'
import { Add as AddIcon, Delete as DeleteIcon } from '@mui/icons-material'
import { scansApi, ScanCreate } from '../api/scans'
import { projectsApi } from '../api/projects'
import { useSnackbar } from 'notistack'
import { useState } from 'react'

export default function Scans() {
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)

  const { data: scans, isLoading } = useQuery({
    queryKey: ['scans'],
    queryFn: () => scansApi.list(),
  })

  const { data: projects } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  // Create a map for quick project lookup
  const projectMap = new Map(projects?.map(p => [p.id, p.name]) || [])

  const createMutation = useMutation({
    mutationFn: (data: ScanCreate) => scansApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      setOpen(false)
      enqueueSnackbar('Scan started successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to start scan', { variant: 'error' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => scansApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      enqueueSnackbar('Scan deleted successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to delete scan',
        { variant: 'error' }
      )
    },
  })

  const handleDelete = (scanId: string, scanStatus: string) => {
    if (scanStatus === 'running') {
      enqueueSnackbar('Cannot delete a scan that is currently running', { variant: 'warning' })
      return
    }
    if (window.confirm('Are you sure you want to delete this scan? This action cannot be undone.')) {
      deleteMutation.mutate(scanId)
    }
  }

  const handleCreate = (data: ScanCreate) => {
    createMutation.mutate(data)
  }

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography 
          variant="h4" 
          sx={{ 
            fontWeight: 400,
            fontSize: '1.875rem',
            letterSpacing: '-0.01em',
            color: 'text.primary',
            background: 'linear-gradient(135deg, #8B5CF6 0%, #06B6D4 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text',
            lineHeight: 1.4,
          }}
        >
          Scans
        </Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={() => setOpen(true)}
        >
          New Scan
        </Button>
      </Box>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Project</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Started</TableCell>
              <TableCell>Completed</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {scans?.map((scan) => (
              <TableRow key={scan.id} hover>
                <TableCell>{projectMap.get(scan.project_id) || scan.project_id}</TableCell>
                <TableCell>
                  <Chip label={scan.scan_type} size="small" />
                </TableCell>
                <TableCell>
                  <Chip
                    label={scan.status}
                    size="small"
                    color={
                      scan.status === 'completed'
                        ? 'success'
                        : scan.status === 'failed'
                        ? 'error'
                        : scan.status === 'running'
                        ? 'info'
                        : 'default'
                    }
                  />
                </TableCell>
                <TableCell>
                  {scan.started_at
                    ? new Date(scan.started_at).toLocaleString()
                    : 'N/A'}
                </TableCell>
                <TableCell>
                  {scan.completed_at
                    ? new Date(scan.completed_at).toLocaleString()
                    : 'N/A'}
                </TableCell>
                <TableCell align="right">
                  <Box sx={{ display: 'flex', gap: 1, justifyContent: 'flex-end' }}>
                    <Button
                      size="small"
                      onClick={() => navigate(`/scans/${scan.id}`)}
                    >
                      View
                    </Button>
                    <Button
                      size="small"
                      color="error"
                      startIcon={<DeleteIcon />}
                      onClick={() => handleDelete(scan.id, scan.status)}
                      disabled={deleteMutation.isPending || scan.status === 'running'}
                    >
                      Delete
                    </Button>
                  </Box>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>

      <ScanDialog
        open={open}
        onClose={() => setOpen(false)}
        onSubmit={handleCreate}
        projects={projects || []}
      />
    </Box>
  )
}

function ScanDialog({
  open,
  onClose,
  onSubmit,
  projects,
}: {
  open: boolean
  onClose: () => void
  onSubmit: (data: ScanCreate) => void
  projects: any[]
}) {
  const [formData, setFormData] = useState<ScanCreate>({
    project_id: '',
    scan_type: 'static_code',
    configuration: {},
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    onSubmit(formData)
  }

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <form onSubmit={handleSubmit}>
        <DialogTitle>Create New Scan</DialogTitle>
        <DialogContent>
          <TextField
            fullWidth
            select
            label="Project"
            value={formData.project_id}
            onChange={(e) => setFormData({ ...formData, project_id: e.target.value })}
            margin="normal"
            required
          >
            {projects.map((project) => (
              <MenuItem key={project.id} value={project.id}>
                {project.name}
              </MenuItem>
            ))}
          </TextField>
          <TextField
            fullWidth
            select
            label="Scan Type"
            value={formData.scan_type}
            onChange={(e) => setFormData({ ...formData, scan_type: e.target.value })}
            margin="normal"
            required
          >
            <MenuItem value="static_code">Static Code Analysis</MenuItem>
            <MenuItem value="firmware">Firmware Analysis</MenuItem>
            <MenuItem value="can_bus">CAN Bus</MenuItem>
            <MenuItem value="api">API</MenuItem>
            <MenuItem value="ota">OTA</MenuItem>
            <MenuItem value="v2x">V2X</MenuItem>
            <MenuItem value="crypto_inventory">Crypto Inventory</MenuItem>
            <MenuItem value="runtime_behavioral">Runtime & Behavioral Analysis</MenuItem>
            <MenuItem value="automated_tara">Automated TARA & Threat Modeling</MenuItem>
            <MenuItem value="cloud_backend">Cloud & Backend Security</MenuItem>
            <MenuItem value="ai_autonomous">AI / Autonomous Security</MenuItem>
            <MenuItem value="comprehensive">Comprehensive</MenuItem>
          </TextField>
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="contained">
            Start Scan
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  )
}

