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
  Switch,
  FormControlLabel,
  Select,
  FormControl,
  InputLabel,
  Alert,
  Link,
} from '@mui/material'
import {
  Add as AddIcon,
  Edit as EditIcon,
  Delete as DeleteIcon,
  Download as DownloadIcon,
  Description as DocumentIcon,
} from '@mui/icons-material'
import { documentsApi, Document, DocumentCreate, DocumentUpdate } from '../api/documents'
import { projectsApi } from '../api/projects'
import { useSnackbar } from 'notistack'

const DOCUMENT_TYPES = [
  { value: 'policy', label: 'Policy' },
  { value: 'procedure', label: 'Procedure' },
  { value: 'standard', label: 'Standard' },
  { value: 'evidence', label: 'Evidence' },
  { value: 'report', label: 'Report' },
  { value: 'certificate', label: 'Certificate' },
  { value: 'audit_report', label: 'Audit Report' },
  { value: 'risk_assessment', label: 'Risk Assessment' },
  { value: 'security_requirement', label: 'Security Requirement' },
  { value: 'test_result', label: 'Test Result' },
  { value: 'remediation_plan', label: 'Remediation Plan' },
  { value: 'other', label: 'Other' },
]

const DOCUMENT_STATUSES = [
  { value: 'draft', label: 'Draft' },
  { value: 'under_review', label: 'Under Review' },
  { value: 'approved', label: 'Approved' },
  { value: 'archived', label: 'Archived' },
  { value: 'obsolete', label: 'Obsolete' },
]

const COMPLIANCE_STANDARDS = [
  { value: 'iso_sae_21434', label: 'ISO/SAE 21434' },
  { value: 'unece_r155', label: 'UNECE R155' },
  { value: 'unece_r156', label: 'UNECE R156' },
  { value: 'autosar_security', label: 'AUTOSAR Security' },
  { value: 'nist_csf', label: 'NIST CSF' },
  { value: 'nist_800_53', label: 'NIST 800-53' },
]

export default function Documents() {
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<Document | null>(null)
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [filters, setFilters] = useState({
    project_id: '',
    standard: '',
    document_type: '',
    status: '',
  })

  const [formData, setFormData] = useState<DocumentCreate>({
    title: '',
    description: '',
    document_type: 'policy',
    project_id: '',
    standard: '',
    clause_id: '',
    clause_title: '',
    version: '1.0',
    tags: [],
    is_public: false,
  })

  const { data: documents, isLoading } = useQuery({
    queryKey: ['documents', filters],
    queryFn: () => documentsApi.list({
      project_id: filters.project_id || undefined,
      standard: filters.standard || undefined,
      document_type: filters.document_type || undefined,
      status: filters.status || undefined,
    }),
  })

  const { data: projects } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const uploadMutation = useMutation({
    mutationFn: ({ file, data }: { file: File; data: DocumentCreate }) =>
      documentsApi.upload(file, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['documents'] })
      setOpen(false)
      resetForm()
      enqueueSnackbar('Document uploaded successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to upload document',
        { variant: 'error' }
      )
    },
  })

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: DocumentUpdate }) =>
      documentsApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['documents'] })
      setOpen(false)
      setEditing(null)
      resetForm()
      enqueueSnackbar('Document updated successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to update document',
        { variant: 'error' }
      )
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => documentsApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['documents'] })
      enqueueSnackbar('Document deleted successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to delete document',
        { variant: 'error' }
      )
    },
  })

  const downloadMutation = useMutation({
    mutationFn: async (id: string) => {
      const blob = await documentsApi.download(id)
      const doc = documents?.find(d => d.id === id)
      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = doc?.file_name || 'document'
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)
    },
    onSuccess: () => {
      enqueueSnackbar('Document downloaded successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to download document', { variant: 'error' })
    },
  })

  const resetForm = () => {
    setFormData({
      title: '',
      description: '',
      document_type: 'policy',
      project_id: '',
      standard: '',
      clause_id: '',
      clause_title: '',
      version: '1.0',
      tags: [],
      is_public: false,
    })
    setSelectedFile(null)
  }

  const handleOpen = (doc?: Document) => {
    if (doc) {
      setEditing(doc)
      setFormData({
        title: doc.title,
        description: doc.description || '',
        document_type: doc.document_type,
        project_id: doc.project_id || '',
        standard: doc.standard || '',
        clause_id: doc.clause_id || '',
        clause_title: doc.clause_title || '',
        version: doc.version,
        tags: doc.tags || [],
        is_public: doc.is_public,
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
      const updateData: DocumentUpdate = {
        title: formData.title,
        description: formData.description,
        document_type: formData.document_type,
        standard: formData.standard || undefined,
        clause_id: formData.clause_id || undefined,
        clause_title: formData.clause_title || undefined,
        version: formData.version,
        tags: formData.tags,
        is_public: formData.is_public,
      }
      updateMutation.mutate({ id: editing.id, data: updateData })
    } else {
      if (!selectedFile) {
        enqueueSnackbar('Please select a file to upload', { variant: 'error' })
        return
      }
      uploadMutation.mutate({ file: selectedFile, data: formData })
    }
  }

  const handleDelete = (doc: Document) => {
    if (window.confirm(`Are you sure you want to delete "${doc.title}"?`)) {
      deleteMutation.mutate(doc.id)
    }
  }

  const handleDownload = (doc: Document) => {
    downloadMutation.mutate(doc.id)
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'approved':
        return 'success'
      case 'under_review':
        return 'warning'
      case 'archived':
      case 'obsolete':
        return 'default'
      default:
        return 'info'
    }
  }

  const formatFileSize = (bytes: string | null) => {
    if (!bytes) return 'N/A'
    const size = parseInt(bytes)
    if (size < 1024) return `${size} B`
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(2)} KB`
    return `${(size / (1024 * 1024)).toFixed(2)} MB`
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
        <Typography variant="h4" sx={{ fontWeight: 400, color: 'text.primary' }}>Document Management</Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={() => handleOpen()}
        >
          Upload Document
        </Button>
      </Box>

      {/* Filters */}
      <Paper sx={{ p: 2, mb: 3 }}>
        <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
          <FormControl size="small" sx={{ minWidth: 200 }}>
            <InputLabel>Project</InputLabel>
            <Select
              value={filters.project_id}
              onChange={(e) => setFilters({ ...filters, project_id: e.target.value })}
              label="Project"
            >
              <MenuItem value="">All Projects</MenuItem>
              {projects?.map((p) => (
                <MenuItem key={p.id} value={p.id}>
                  {p.name}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl size="small" sx={{ minWidth: 200 }}>
            <InputLabel>Standard</InputLabel>
            <Select
              value={filters.standard}
              onChange={(e) => setFilters({ ...filters, standard: e.target.value })}
              label="Standard"
            >
              <MenuItem value="">All Standards</MenuItem>
              {COMPLIANCE_STANDARDS.map((s) => (
                <MenuItem key={s.value} value={s.value}>
                  {s.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl size="small" sx={{ minWidth: 200 }}>
            <InputLabel>Document Type</InputLabel>
            <Select
              value={filters.document_type}
              onChange={(e) => setFilters({ ...filters, document_type: e.target.value })}
              label="Document Type"
            >
              <MenuItem value="">All Types</MenuItem>
              {DOCUMENT_TYPES.map((t) => (
                <MenuItem key={t.value} value={t.value}>
                  {t.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
          <FormControl size="small" sx={{ minWidth: 200 }}>
            <InputLabel>Status</InputLabel>
            <Select
              value={filters.status}
              onChange={(e) => setFilters({ ...filters, status: e.target.value })}
              label="Status"
            >
              <MenuItem value="">All Statuses</MenuItem>
              {DOCUMENT_STATUSES.map((s) => (
                <MenuItem key={s.value} value={s.value}>
                  {s.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
        </Box>
      </Paper>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Title</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Standard</TableCell>
              <TableCell>Clause</TableCell>
              <TableCell>Project</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Version</TableCell>
              <TableCell>File</TableCell>
              <TableCell>Uploaded By</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {documents?.map((doc) => (
              <TableRow key={doc.id}>
                <TableCell>
                  <Box>
                    <Typography variant="body2" fontWeight="medium">
                      {doc.title}
                    </Typography>
                    {doc.description && (
                      <Typography variant="caption" color="text.secondary">
                        {doc.description.substring(0, 50)}...
                      </Typography>
                    )}
                  </Box>
                </TableCell>
                <TableCell>
                  <Chip
                    label={DOCUMENT_TYPES.find(t => t.value === doc.document_type)?.label || doc.document_type}
                    size="small"
                  />
                </TableCell>
                <TableCell>
                  {doc.standard ? (
                    <Chip
                      label={COMPLIANCE_STANDARDS.find(s => s.value === doc.standard)?.label || doc.standard}
                      size="small"
                      color="primary"
                    />
                  ) : (
                    '-'
                  )}
                </TableCell>
                <TableCell>
                  {doc.clause_id ? (
                    <Box>
                      <Typography variant="body2">{doc.clause_id}</Typography>
                      {doc.clause_title && (
                        <Typography variant="caption" color="text.secondary">
                          {doc.clause_title.substring(0, 30)}...
                        </Typography>
                      )}
                    </Box>
                  ) : (
                    '-'
                  )}
                </TableCell>
                <TableCell>
                  {doc.project_id ? (
                    <Link
                      component="button"
                      variant="body2"
                      onClick={() => navigate(`/projects/${doc.project_id}`)}
                    >
                      {projects?.find(p => p.id === doc.project_id)?.name || doc.project_id}
                    </Link>
                  ) : (
                    'General'
                  )}
                </TableCell>
                <TableCell>
                  <Chip
                    label={DOCUMENT_STATUSES.find(s => s.value === doc.status)?.label || doc.status}
                    size="small"
                    color={getStatusColor(doc.status) as any}
                  />
                </TableCell>
                <TableCell>{doc.version}</TableCell>
                <TableCell>
                  <Box>
                    <Typography variant="body2">{doc.file_name}</Typography>
                    <Typography variant="caption" color="text.secondary">
                      {formatFileSize(doc.file_size)}
                    </Typography>
                  </Box>
                </TableCell>
                <TableCell>{doc.uploaded_by || '-'}</TableCell>
                <TableCell>
                  <IconButton
                    size="small"
                    onClick={() => handleDownload(doc)}
                    color="primary"
                    title="Download"
                  >
                    <DownloadIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => handleOpen(doc)}
                    color="primary"
                    title="Edit"
                  >
                    <EditIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => handleDelete(doc)}
                    color="error"
                    title="Delete"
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
          {editing ? 'Edit Document' : 'Upload New Document'}
        </DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 2 }}>
            {!editing && (
              <Box>
                <input
                  accept="*/*"
                  style={{ display: 'none' }}
                  id="file-upload"
                  type="file"
                  onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                />
                <label htmlFor="file-upload">
                  <Button variant="outlined" component="span" startIcon={<DocumentIcon />} fullWidth>
                    {selectedFile ? selectedFile.name : 'Select File'}
                  </Button>
                </label>
                {selectedFile && (
                  <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>
                    Size: {formatFileSize(selectedFile.size.toString())}
                  </Typography>
                )}
              </Box>
            )}
            <TextField
              label="Title"
              value={formData.title}
              onChange={(e) => setFormData({ ...formData, title: e.target.value })}
              required
              fullWidth
            />
            <TextField
              label="Description"
              value={formData.description}
              onChange={(e) => setFormData({ ...formData, description: e.target.value })}
              multiline
              rows={3}
              fullWidth
            />
            <FormControl fullWidth>
              <InputLabel>Document Type</InputLabel>
              <Select
                value={formData.document_type}
                onChange={(e) => setFormData({ ...formData, document_type: e.target.value })}
                label="Document Type"
              >
                {DOCUMENT_TYPES.map((t) => (
                  <MenuItem key={t.value} value={t.value}>
                    {t.label}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <InputLabel>Project (Optional)</InputLabel>
              <Select
                value={formData.project_id}
                onChange={(e) => setFormData({ ...formData, project_id: e.target.value })}
                label="Project (Optional)"
              >
                <MenuItem value="">General</MenuItem>
                {projects?.map((p) => (
                  <MenuItem key={p.id} value={p.id}>
                    {p.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <InputLabel>Compliance Standard (Optional)</InputLabel>
              <Select
                value={formData.standard}
                onChange={(e) => setFormData({ ...formData, standard: e.target.value })}
                label="Compliance Standard (Optional)"
              >
                <MenuItem value="">None</MenuItem>
                {COMPLIANCE_STANDARDS.map((s) => (
                  <MenuItem key={s.value} value={s.value}>
                    {s.label}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <TextField
              label="Clause ID (e.g., ISO 21434-6.4.2)"
              value={formData.clause_id}
              onChange={(e) => setFormData({ ...formData, clause_id: e.target.value })}
              fullWidth
            />
            <TextField
              label="Clause Title"
              value={formData.clause_title}
              onChange={(e) => setFormData({ ...formData, clause_title: e.target.value })}
              fullWidth
            />
            <TextField
              label="Version"
              value={formData.version}
              onChange={(e) => setFormData({ ...formData, version: e.target.value })}
              fullWidth
            />
            {editing && (
              <FormControl fullWidth>
                <InputLabel>Status</InputLabel>
                <Select
                  value={editing.status}
                  onChange={(e) => {
                    const updateData: DocumentUpdate = { status: e.target.value }
                    updateMutation.mutate({ id: editing.id, data: updateData })
                  }}
                  label="Status"
                >
                  {DOCUMENT_STATUSES.map((s) => (
                    <MenuItem key={s.value} value={s.value}>
                      {s.label}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            )}
            <FormControlLabel
              control={
                <Switch
                  checked={formData.is_public}
                  onChange={(e) => setFormData({ ...formData, is_public: e.target.checked })}
                />
              }
              label="Public (visible to all project members)"
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={handleClose}>Cancel</Button>
          <Button
            onClick={handleSubmit}
            variant="contained"
            disabled={uploadMutation.isPending || updateMutation.isPending}
          >
            {editing ? 'Update' : 'Upload'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

