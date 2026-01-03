import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, useRef } from 'react'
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
  InputAdornment,
  IconButton as MuiIconButton,
  Checkbox,
  FormControlLabel,
  Divider,
} from '@mui/material'
import {
  Add as AddIcon,
  Edit as EditIcon,
  Delete as DeleteIcon,
  Visibility as ViewIcon,
  Folder as FolderIcon,
  Clear as ClearIcon,
  AccountTree as GitIcon,
} from '@mui/icons-material'
import { projectsApi, Project, ProjectCreate } from '../api/projects'
import { useSnackbar } from 'notistack'

export default function Projects() {
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<Project | null>(null)

  const { data: projects, isLoading } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const createMutation = useMutation({
    mutationFn: (data: ProjectCreate) => projectsApi.create(data),
    onSuccess: async () => {
      setOpen(false)
      enqueueSnackbar('Project created successfully', { variant: 'success' })
      // Invalidate and refetch to ensure list is updated
      await queryClient.invalidateQueries({ queryKey: ['projects'] })
      await queryClient.refetchQueries({ queryKey: ['projects'] })
    },
    onError: (error: any) => {
      const errorMessage = error?.response?.data?.detail || error?.message || 'Failed to create project'
      enqueueSnackbar(errorMessage, { variant: 'error' })
      console.error('Project creation error:', error)
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => projectsApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['projects'] })
      enqueueSnackbar('Project deleted successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to delete project', { variant: 'error' })
    },
  })

  const handleCreate = (data: ProjectCreate) => {
    createMutation.mutate(data)
  }

  const handleDelete = (id: string) => {
    if (window.confirm('Are you sure you want to delete this project?')) {
      deleteMutation.mutate(id)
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
            background: 'linear-gradient(135deg, #10B981 0%, #3B82F6 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text',
            lineHeight: 1.4,
          }}
        >
          Projects
        </Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={() => {
            setEditing(null)
            setOpen(true)
          }}
        >
          New Project
        </Button>
      </Box>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Name</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Platform</TableCell>
              <TableCell>Version</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Created</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {projects?.map((project) => (
              <TableRow key={project.id} hover>
                <TableCell>{project.name}</TableCell>
                <TableCell>
                  <Chip label={project.project_type} size="small" />
                </TableCell>
                <TableCell>
                  <Chip label={project.platform_type} size="small" variant="outlined" />
                </TableCell>
                <TableCell>{project.version || 'N/A'}</TableCell>
                <TableCell>
                  <Chip
                    label={project.status}
                    size="small"
                    color={project.status === 'active' ? 'success' : 'default'}
                  />
                </TableCell>
                <TableCell>{new Date(project.created_at).toLocaleDateString()}</TableCell>
                <TableCell align="right">
                  <IconButton
                    size="small"
                    onClick={() => navigate(`/projects/${project.id}`)}
                  >
                    <ViewIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    onClick={() => {
                      setEditing(project)
                      setOpen(true)
                    }}
                  >
                    <EditIcon />
                  </IconButton>
                  <IconButton
                    size="small"
                    color="error"
                    onClick={() => handleDelete(project.id)}
                  >
                    <DeleteIcon />
                  </IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>

      <ProjectDialog
        open={open}
        onClose={() => setOpen(false)}
        onSubmit={handleCreate}
        editing={editing}
      />
    </Box>
  )
}

function ProjectDialog({
  open,
  onClose,
  onSubmit,
  editing,
}: {
  open: boolean
  onClose: () => void
  onSubmit: (data: ProjectCreate) => void
  editing: Project | null
}) {
  const [formData, setFormData] = useState<ProjectCreate>({
    name: editing?.name || '',
    description: editing?.description || '',
    project_type: editing?.project_type || 'software',
    platform_type: editing?.platform_type || 'custom',
    version: editing?.version || '',
    manufacturer: editing?.manufacturer || '',
    model: editing?.model || '',
    source_path: editing?.source_path || '',
    git_url: editing?.git_url || '',
    git_branch: editing?.git_branch || 'main',
    initialize_git: false,
  })
  
  const directoryInputRef = useRef<HTMLInputElement>(null)

  const handleDirectorySelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = event.target.files
    if (files && files.length > 0) {
      // Get the directory name from the first file
      // Note: Browser security prevents getting full file system paths
      // webkitRelativePath gives us a relative path like "directory/file.txt"
      const firstFile = files[0]
      let dirName = ''
      
      if (firstFile.webkitRelativePath) {
        // Extract directory name from relative path
        // webkitRelativePath format: "directory/subdirectory/file.txt"
        const parts = firstFile.webkitRelativePath.split('/')
        if (parts.length > 1) {
          // Get the root directory name
          dirName = parts[0]
        }
      } else {
        // Fallback: use file name's directory
        dirName = firstFile.name
      }
      
      if (dirName) {
        // Show a prompt to help user enter the full path
        const currentPath = formData.source_path || ''
        // If user already has a path, don't overwrite it
        if (!currentPath) {
          // Set just the directory name as a hint, user needs to enter full path
          setFormData({ ...formData, source_path: dirName })
        }
        // Show a helpful message (we'll use the helperText in the TextField for this)
      }
    }
    // Reset input so same directory can be selected again
    if (event.target) {
      event.target.value = ''
    }
  }

  const handleClearPath = () => {
    setFormData({ ...formData, source_path: '' })
  }

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    // Reset form after submission
    if (!editing) {
      setFormData({
        name: '',
        description: '',
        project_type: 'software',
        platform_type: 'custom',
        version: '',
        manufacturer: '',
        model: '',
        source_path: '',
        git_url: '',
        git_branch: 'main',
        initialize_git: false,
      })
    }
    onSubmit(formData)
  }

  return (
    <Dialog open={open} onClose={onClose} maxWidth="sm" fullWidth>
      <form onSubmit={handleSubmit}>
        <DialogTitle>{editing ? 'Edit Project' : 'Create New Project'}</DialogTitle>
        <DialogContent>
          <TextField
            fullWidth
            label="Name"
            value={formData.name}
            onChange={(e) => setFormData({ ...formData, name: e.target.value })}
            margin="normal"
            required
          />
          <TextField
            fullWidth
            label="Description"
            value={formData.description}
            onChange={(e) => setFormData({ ...formData, description: e.target.value })}
            margin="normal"
            multiline
            rows={3}
          />
          <TextField
            fullWidth
            select
            label="Project Type"
            value={formData.project_type}
            onChange={(e) => setFormData({ ...formData, project_type: e.target.value })}
            margin="normal"
            required
          >
            <MenuItem value="vehicle">Vehicle</MenuItem>
            <MenuItem value="ecu">ECU</MenuItem>
            <MenuItem value="firmware">Firmware</MenuItem>
            <MenuItem value="software">Software</MenuItem>
            <MenuItem value="ota_update">OTA Update</MenuItem>
            <MenuItem value="v2x_system">V2X System</MenuItem>
          </TextField>
          <TextField
            fullWidth
            select
            label="Platform Type"
            value={formData.platform_type}
            onChange={(e) => setFormData({ ...formData, platform_type: e.target.value })}
            margin="normal"
            required
          >
            <MenuItem value="autosar_classic">AUTOSAR Classic</MenuItem>
            <MenuItem value="autosar_adaptive">AUTOSAR Adaptive</MenuItem>
            <MenuItem value="ros2">ROS2</MenuItem>
            <MenuItem value="custom">Custom</MenuItem>
            <MenuItem value="mixed">Mixed</MenuItem>
          </TextField>
          <TextField
            fullWidth
            label="Version"
            value={formData.version}
            onChange={(e) => setFormData({ ...formData, version: e.target.value })}
            margin="normal"
          />
          <TextField
            fullWidth
            label="Manufacturer"
            value={formData.manufacturer}
            onChange={(e) => setFormData({ ...formData, manufacturer: e.target.value })}
            margin="normal"
          />
          <TextField
            fullWidth
            label="Model"
            value={formData.model}
            onChange={(e) => setFormData({ ...formData, model: e.target.value })}
            margin="normal"
          />
          <Box sx={{ mt: 2, mb: 1 }}>
            <Typography variant="body2" sx={{ mb: 1, color: 'text.secondary' }}>
              Source Code Directory
            </Typography>
            <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
              <TextField
                fullWidth
                label="Source Code Path"
                value={formData.source_path}
                onChange={(e) => setFormData({ ...formData, source_path: e.target.value })}
                placeholder="/Users/username/Downloads/autodaifend_threat_samples"
                helperText="Enter the FULL absolute path to your source code directory (e.g., /Users/username/Downloads/myproject). The folder icon can help identify the directory name, but you must enter the full path manually."
                InputProps={{
                  endAdornment: formData.source_path ? (
                    <InputAdornment position="end">
                      <MuiIconButton
                        edge="end"
                        onClick={handleClearPath}
                        size="small"
                        aria-label="clear path"
                      >
                        <ClearIcon />
                      </MuiIconButton>
                    </InputAdornment>
                  ) : (
                    <InputAdornment position="end">
                      <input
                        type="file"
                        ref={directoryInputRef}
                        onChange={handleDirectorySelect}
                        {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
                        multiple
                        style={{ display: 'none' }}
                        id="directory-input"
                      />
                      <MuiIconButton
                        edge="end"
                        onClick={() => directoryInputRef.current?.click()}
                        size="small"
                        aria-label="select directory"
                        component="span"
                        title="Click to browse and get directory name, then enter full path manually"
                      >
                        <FolderIcon />
                      </MuiIconButton>
                    </InputAdornment>
                  ),
                }}
              />
            </Box>
            <Typography variant="caption" sx={{ mt: 0.5, display: 'block', color: 'warning.main' }}>
              ⚠️ Important: Browser security prevents getting full file paths. After clicking the folder icon to browse, 
              you'll see the directory name. You must then manually enter the COMPLETE absolute path 
              (e.g., /Users/yourname/Downloads/autodaifend_threat_samples). 
              Relative paths will be resolved relative to the backend working directory.
            </Typography>
          </Box>

          <Divider sx={{ my: 2 }} />

          <Box sx={{ mt: 2 }}>
            <Typography variant="body2" sx={{ mb: 1, color: 'text.secondary', display: 'flex', alignItems: 'center', gap: 1 }}>
              <GitIcon fontSize="small" />
              Git Integration
            </Typography>
            
            <TextField
              fullWidth
              label="Git Repository URL"
              value={formData.git_url || ''}
              onChange={(e) => setFormData({ ...formData, git_url: e.target.value })}
              placeholder="https://github.com/user/repo.git or git@github.com:user/repo.git"
              margin="normal"
              helperText="If provided, the repository will be cloned to the source path. Leave empty to use local directory."
            />
            
            {formData.git_url && (
              <TextField
                fullWidth
                label="Git Branch"
                value={formData.git_branch || 'main'}
                onChange={(e) => setFormData({ ...formData, git_branch: e.target.value })}
                margin="normal"
                helperText="Branch to checkout (default: main)"
              />
            )}

            {!formData.git_url && formData.source_path && (
              <FormControlLabel
                control={
                  <Checkbox
                    checked={formData.initialize_git || false}
                    onChange={(e) => setFormData({ ...formData, initialize_git: e.target.checked })}
                  />
                }
                label="Initialize Git repository in source path"
                sx={{ mt: 1 }}
              />
            )}

            <Typography variant="caption" sx={{ mt: 1, display: 'block', color: 'text.secondary' }}>
              💡 Tip: Provide a Git URL to clone a repository, or check "Initialize Git" to create a new git repo in your source path.
            </Typography>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="contained">
            {editing ? 'Update' : 'Create'}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  )
}

