import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams, useNavigate } from 'react-router-dom'
import {
  Box,
  Typography,
  Card,
  CardContent,
  Grid,
  Chip,
  Button,
  CircularProgress,
  Tabs,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
} from '@mui/material'
import {
  Security as SecurityIcon,
  BugReport as VulnerabilitiesIcon,
  Warning as ThreatsIcon,
  Assessment as ReportsIcon,
  Science as QuantumIcon,
  Delete as DeleteIcon,
} from '@mui/icons-material'
import { projectsApi } from '../api/projects'
import { scansApi } from '../api/scans'
import { vulnerabilitiesApi } from '../api/vulnerabilities'
import { threatsApi } from '../api/threats'
import { useSnackbar } from 'notistack'
import { useState } from 'react'

export default function ProjectDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [tab, setTab] = useState(0)

  const { data: project, isLoading, error: projectError } = useQuery({
    queryKey: ['project', id],
    queryFn: () => projectsApi.get(id!),
    enabled: !!id,
    retry: 1,
  })

  const { data: scans, error: scansError } = useQuery({
    queryKey: ['scans', id],
    queryFn: () => scansApi.list(id),
    enabled: !!id,
    retry: 1,
  })

  const { data: vulnerabilities, error: vulnerabilitiesError } = useQuery({
    queryKey: ['vulnerabilities', id],
    queryFn: () => vulnerabilitiesApi.list({ project_id: id }),
    enabled: !!id,
    retry: 1,
  })

  const { data: threats, error: threatsError } = useQuery({
    queryKey: ['threats', id],
    queryFn: () => threatsApi.list({ project_id: id }),
    enabled: !!id,
    retry: 1,
  })

  const deleteScanMutation = useMutation({
    mutationFn: (scanId: string) => scansApi.delete(scanId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans', id] })
      enqueueSnackbar('Scan deleted successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to delete scan',
        { variant: 'error' }
      )
    },
  })

  const handleDeleteScan = (scanId: string, scanStatus: string) => {
    if (scanStatus === 'running') {
      enqueueSnackbar('Cannot delete a scan that is currently running', { variant: 'warning' })
      return
    }
    if (window.confirm('Are you sure you want to delete this scan? This action cannot be undone.')) {
      deleteScanMutation.mutate(scanId)
    }
  }

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (projectError) {
    return (
      <Box sx={{ p: 4 }}>
        <Typography variant="h6" color="error">
          Error loading project
        </Typography>
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
          {projectError instanceof Error ? projectError.message : 'Unknown error occurred'}
        </Typography>
        <Button
          variant="contained"
          onClick={() => navigate('/projects')}
          sx={{ mt: 2 }}
        >
          Back to Projects
        </Button>
      </Box>
    )
  }

  if (!project) {
    return (
      <Box sx={{ p: 4 }}>
        <Typography variant="h6">Project not found</Typography>
        <Button
          variant="contained"
          onClick={() => navigate('/projects')}
          sx={{ mt: 2 }}
        >
          Back to Projects
        </Button>
      </Box>
    )
  }

  const criticalVulns = vulnerabilities?.filter((v) => v.severity === 'critical').length || 0
  const highVulns = vulnerabilities?.filter((v) => v.severity === 'high').length || 0

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" sx={{ fontWeight: 400, mb: 1, color: 'primary.main' }}>
            {project.name}
          </Typography>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Chip label={project.project_type} />
            <Chip label={project.platform_type} variant="outlined" />
            {project.version && <Chip label={`v${project.version}`} size="small" />}
          </Box>
        </Box>
        <Button
          variant="contained"
          startIcon={<ReportsIcon />}
          onClick={() => navigate(`/reports?project_id=${id}`)}
        >
          Generate Report
        </Button>
      </Box>

      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="text.secondary" gutterBottom>
                Total Scans
              </Typography>
              <Typography variant="h4">{scans?.length || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="text.secondary" gutterBottom>
                Vulnerabilities
              </Typography>
              <Typography variant="h4">{vulnerabilities?.length || 0}</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="text.secondary" gutterBottom>
                Critical
              </Typography>
              <Typography variant="h4" color="error">
                {criticalVulns}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography color="text.secondary" gutterBottom>
                High
              </Typography>
              <Typography variant="h4" color="warning.main">
                {highVulns}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      <Card>
        <Tabs value={tab} onChange={(_, v) => setTab(v)}>
          <Tab icon={<SecurityIcon />} label="Scans" />
          <Tab icon={<VulnerabilitiesIcon />} label="Vulnerabilities" />
          <Tab icon={<ThreatsIcon />} label="Threats" />
          <Tab icon={<QuantumIcon />} label="Quantum Crypto" />
        </Tabs>

        <Box sx={{ p: 3 }}>
          {tab === 0 && (
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Type</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>Started</TableCell>
                    <TableCell>Completed</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {scans?.map((scan) => (
                    <TableRow key={scan.id}>
                      <TableCell>{scan.scan_type}</TableCell>
                      <TableCell>
                        <Chip
                          label={scan.status}
                          size="small"
                          color={
                            scan.status === 'completed'
                              ? 'success'
                              : scan.status === 'failed'
                              ? 'error'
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
                            onClick={() => handleDeleteScan(scan.id, scan.status)}
                            disabled={deleteScanMutation.isPending || scan.status === 'running'}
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
          )}

          {tab === 1 && (
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Title</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>CVSS</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {vulnerabilities?.map((vuln) => (
                    <TableRow key={vuln.id}>
                      <TableCell>{vuln.title}</TableCell>
                      <TableCell>
                        <Chip
                          label={vuln.severity}
                          size="small"
                          color={
                            vuln.severity === 'critical'
                              ? 'error'
                              : vuln.severity === 'high'
                              ? 'warning'
                              : 'default'
                          }
                        />
                      </TableCell>
                      <TableCell>{vuln.status}</TableCell>
                      <TableCell>{vuln.cvss_score?.toFixed(1) || 'N/A'}</TableCell>
                      <TableCell align="right">
                        <Button
                          size="small"
                          onClick={() => navigate(`/vulnerabilities/${vuln.id}`)}
                        >
                          View
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}

          {tab === 2 && (
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Title</TableCell>
                    <TableCell>Threat Level</TableCell>
                    <TableCell>Risk Score</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {threats?.map((threat) => (
                    <TableRow key={threat.id}>
                      <TableCell>{threat.title}</TableCell>
                      <TableCell>
                        <Chip
                          label={threat.threat_level}
                          size="small"
                          color={
                            threat.threat_level === 'critical'
                              ? 'error'
                              : threat.threat_level === 'high'
                              ? 'warning'
                              : 'default'
                          }
                        />
                      </TableCell>
                      <TableCell>{(threat.risk_score || 0).toFixed(2)}</TableCell>
                      <TableCell>{threat.status}</TableCell>
                      <TableCell align="right">
                        <Button
                          size="small"
                          onClick={() => navigate(`/threats/${threat.id}`)}
                        >
                          View
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}

          {tab === 3 && (
            <Card>
              <CardContent>
                <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
                  Quantum-Ready Crypto Suite
                </Typography>
                <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
                  Analyze cryptographic usage, generate Crypto-BOM, and assess quantum readiness.
                </Typography>
                <Button
                  variant="contained"
                  startIcon={<QuantumIcon />}
                  onClick={() => navigate(`/quantum-crypto/${id}`)}
                >
                  Open Quantum Crypto Analysis
                </Button>
              </CardContent>
            </Card>
          )}
        </Box>
      </Card>
    </Box>
  )
}

