import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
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
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  MenuItem,
  CircularProgress,
  Select,
  FormControl,
  InputLabel,
} from '@mui/material'
import {
  Add as AddIcon,
  Delete as DeleteIcon,
  Visibility as ViewIcon,
  Download as DownloadIcon,
  Build as BuildIcon,
} from '@mui/icons-material'
import { casesApi, Case, CaseCreate } from '../api/cases'
import { projectsApi } from '../api/projects'
import { useSnackbar } from 'notistack'

export default function Cases() {
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [buildDialogOpen, setBuildDialogOpen] = useState(false)
  const [formData, setFormData] = useState<CaseCreate>({
    project_id: '',
    title: '',
    description: '',
    case_type: 'compliance_audit',
    target_standard: '',
    target_clause: '',
    case_scope: '',
  })
  const [buildFormData, setBuildFormData] = useState({
    project_id: '',
    case_title: '',
    standard: 'ISO/SAE 21434',
    clause_id: '',
  })

  const { data: cases, isLoading } = useQuery({
    queryKey: ['cases'],
    queryFn: () => casesApi.list(),
  })

  const { data: projects } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const createMutation = useMutation({
    mutationFn: (data: CaseCreate) => casesApi.create(data),
    onSuccess: async () => {
      setOpen(false)
      setFormData({
        project_id: '',
        title: '',
        description: '',
        case_type: 'compliance_audit',
        target_standard: '',
        target_clause: '',
        case_scope: '',
      })
      enqueueSnackbar('Case created successfully', { variant: 'success' })
      await queryClient.invalidateQueries({ queryKey: ['cases'] })
    },
    onError: (error: any) => {
      const errorMessage = error?.response?.data?.detail || error?.message || 'Failed to create case'
      enqueueSnackbar(errorMessage, { variant: 'error' })
    },
  })

  const buildFromComplianceMutation = useMutation({
    mutationFn: () =>
      casesApi.buildFromCompliance(
        buildFormData.project_id,
        buildFormData.case_title,
        buildFormData.standard,
        buildFormData.clause_id || undefined
      ),
    onSuccess: async () => {
      setBuildDialogOpen(false)
      setBuildFormData({
        project_id: '',
        case_title: '',
        standard: 'ISO/SAE 21434',
        clause_id: '',
      })
      enqueueSnackbar('Case built from compliance successfully', { variant: 'success' })
      await queryClient.invalidateQueries({ queryKey: ['cases'] })
    },
    onError: (error: any) => {
      const errorMessage = error?.response?.data?.detail || error?.message || 'Failed to build case'
      enqueueSnackbar(errorMessage, { variant: 'error' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => casesApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['cases'] })
      enqueueSnackbar('Case deleted successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to delete case', { variant: 'error' })
    },
  })

  const exportMutation = useMutation({
    mutationFn: ({ caseId, format }: { caseId: string; format: string }) =>
      casesApi.export(caseId, format),
    onSuccess: (data, variables) => {
      // Download as JSON file
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `case-${variables.caseId}-${variables.format}.json`
      a.click()
      URL.revokeObjectURL(url)
      enqueueSnackbar('Case exported successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to export case', { variant: 'error' })
    },
  })

  const handleCreate = () => {
    if (!formData.project_id || !formData.title) {
      enqueueSnackbar('Please fill in required fields', { variant: 'error' })
      return
    }
    createMutation.mutate(formData)
  }

  const handleBuildFromCompliance = () => {
    if (!buildFormData.project_id || !buildFormData.case_title) {
      enqueueSnackbar('Please fill in required fields', { variant: 'error' })
      return
    }
    buildFromComplianceMutation.mutate()
  }

  const handleDelete = (id: string) => {
    if (window.confirm('Are you sure you want to delete this case?')) {
      deleteMutation.mutate(id)
    }
  }

  const handleExport = (caseId: string, format: string = 'json') => {
    exportMutation.mutate({ caseId, format })
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'approved':
        return 'success'
      case 'review':
        return 'warning'
      case 'rejected':
        return 'error'
      case 'published':
        return 'info'
      default:
        return 'default'
    }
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
            background: 'linear-gradient(135deg, #6366F1 0%, #8B5CF6 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text',
            lineHeight: 1.4,
          }}
        >
          Cybersecurity Cases
        </Typography>
        <Box sx={{ display: 'flex', gap: 2 }}>
          <Button
            variant="outlined"
            startIcon={<BuildIcon />}
            onClick={() => setBuildDialogOpen(true)}
          >
            Build from Compliance
          </Button>
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            onClick={() => setOpen(true)}
          >
            New Case
          </Button>
        </Box>
      </Box>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Title</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Standard</TableCell>
              <TableCell>Clause</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Work Products</TableCell>
              <TableCell>Suppliers</TableCell>
              <TableCell>Created</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {cases?.map((caseItem) => (
              <TableRow key={caseItem.id} hover>
                <TableCell>{caseItem.title}</TableCell>
                <TableCell>
                  <Chip label={caseItem.case_type || 'N/A'} size="small" />
                </TableCell>
                <TableCell>{caseItem.target_standard || 'N/A'}</TableCell>
                <TableCell>{caseItem.target_clause || 'N/A'}</TableCell>
                <TableCell>
                  <Chip
                    label={caseItem.status}
                    size="small"
                    color={getStatusColor(caseItem.status) as any}
                  />
                </TableCell>
                <TableCell>{caseItem.work_products?.length || 0}</TableCell>
                <TableCell>{caseItem.suppliers?.length || 0}</TableCell>
                <TableCell>{new Date(caseItem.created_at).toLocaleDateString()}</TableCell>
                <TableCell align="right">
                  <IconButton
                    size="small"
                    onClick={() => navigate(`/cases/${caseItem.id}`)}
                  >
                    <ViewIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => handleExport(caseItem.id)}
                  >
                    <DownloadIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => handleDelete(caseItem.id)}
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

      {/* Create Case Dialog */}
      <Dialog open={open} onClose={() => setOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>Create New Case</DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 2 }}>
            <FormControl fullWidth>
              <InputLabel>Project *</InputLabel>
              <Select
                value={formData.project_id}
                onChange={(e) => setFormData({ ...formData, project_id: e.target.value })}
                label="Project *"
              >
                {projects?.map((project) => (
                  <MenuItem key={project.id} value={project.id}>
                    {project.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <TextField
              label="Title *"
              fullWidth
              value={formData.title}
              onChange={(e) => setFormData({ ...formData, title: e.target.value })}
            />
            <TextField
              label="Description"
              fullWidth
              multiline
              rows={3}
              value={formData.description}
              onChange={(e) => setFormData({ ...formData, description: e.target.value })}
            />
            <FormControl fullWidth>
              <InputLabel>Case Type</InputLabel>
              <Select
                value={formData.case_type}
                onChange={(e) => setFormData({ ...formData, case_type: e.target.value })}
                label="Case Type"
              >
                <MenuItem value="compliance_audit">Compliance Audit</MenuItem>
                <MenuItem value="certification">Certification</MenuItem>
                <MenuItem value="legal">Legal</MenuItem>
                <MenuItem value="other">Other</MenuItem>
              </Select>
            </FormControl>
            <TextField
              label="Target Standard"
              fullWidth
              value={formData.target_standard}
              onChange={(e) => setFormData({ ...formData, target_standard: e.target.value })}
              placeholder="e.g., ISO/SAE 21434"
            />
            <TextField
              label="Target Clause"
              fullWidth
              value={formData.target_clause}
              onChange={(e) => setFormData({ ...formData, target_clause: e.target.value })}
              placeholder="e.g., 8.4.1"
            />
            <TextField
              label="Case Scope"
              fullWidth
              multiline
              rows={2}
              value={formData.case_scope}
              onChange={(e) => setFormData({ ...formData, case_scope: e.target.value })}
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpen(false)}>Cancel</Button>
          <Button
            onClick={handleCreate}
            variant="contained"
            disabled={createMutation.isPending}
          >
            {createMutation.isPending ? <CircularProgress size={20} /> : 'Create'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Build from Compliance Dialog */}
      <Dialog open={buildDialogOpen} onClose={() => setBuildDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Build Case from Compliance</DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 2 }}>
            <FormControl fullWidth>
              <InputLabel>Project *</InputLabel>
              <Select
                value={buildFormData.project_id}
                onChange={(e) => setBuildFormData({ ...buildFormData, project_id: e.target.value })}
                label="Project *"
              >
                {projects?.map((project) => (
                  <MenuItem key={project.id} value={project.id}>
                    {project.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <TextField
              label="Case Title *"
              fullWidth
              value={buildFormData.case_title}
              onChange={(e) => setBuildFormData({ ...buildFormData, case_title: e.target.value })}
            />
            <FormControl fullWidth>
              <InputLabel>Standard</InputLabel>
              <Select
                value={buildFormData.standard}
                onChange={(e) => setBuildFormData({ ...buildFormData, standard: e.target.value })}
                label="Standard"
              >
                <MenuItem value="ISO/SAE 21434">ISO/SAE 21434</MenuItem>
                <MenuItem value="UNECE R155">UNECE R155</MenuItem>
                <MenuItem value="UNECE R156">UNECE R156</MenuItem>
                <MenuItem value="AUTOSAR Security">AUTOSAR Security</MenuItem>
                <MenuItem value="NIST CSF">NIST CSF</MenuItem>
              </Select>
            </FormControl>
            <TextField
              label="Clause ID (Optional)"
              fullWidth
              value={buildFormData.clause_id}
              onChange={(e) => setBuildFormData({ ...buildFormData, clause_id: e.target.value })}
              placeholder="e.g., 8.4.1"
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setBuildDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleBuildFromCompliance}
            variant="contained"
            disabled={buildFromComplianceMutation.isPending}
          >
            {buildFromComplianceMutation.isPending ? <CircularProgress size={20} /> : 'Build Case'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

