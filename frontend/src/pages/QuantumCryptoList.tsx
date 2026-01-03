import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Box,
  Typography,
  Card,
  CardContent,
  Grid,
  Button,
  CircularProgress,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  Chip,
  Alert,
} from '@mui/material'
import {
  Science as QuantumIcon,
  ArrowForward as ArrowForwardIcon,
  Security as SecurityIcon,
} from '@mui/icons-material'
import { projectsApi } from '../api/projects'
import { quantumCryptoApi } from '../api/quantumCrypto'

export default function QuantumCryptoList() {
  const navigate = useNavigate()

  const { data: projects, isLoading } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const { data: allFindings, isLoading: findingsLoading } = useQuery({
    queryKey: ['quantum-crypto-findings-all'],
    queryFn: async () => {
      if (!projects) return []
      const findingsPromises = projects.map(async (project) => {
        try {
          const findings = await quantumCryptoApi.getFindings(project.id)
          return findings.map((finding) => ({
            ...finding,
            project_id: project.id,
            project_name: project.name,
          }))
        } catch (error) {
          console.error(`Error fetching findings for project ${project.id}:`, error)
          return []
        }
      })
      const results = await Promise.all(findingsPromises)
      return results.flat()
    },
    enabled: !!projects && projects.length > 0,
  })

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  const projectsWithFindings = projects?.filter((project) => {
    const projectFindings = allFindings?.filter((f) => f.project_id === project.id) || []
    return projectFindings.length > 0
  }) || []

  const totalFindings = allFindings?.length || 0
  const quantumWeakFindings = allFindings?.filter((f) => f.is_quantum_weak === true).length || 0

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" sx={{ fontWeight: 400, mb: 1, color: 'primary.main' }}>
            Quantum-Ready Crypto Suite
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Post-quantum cryptography inventory, analysis, and migration planning
          </Typography>
        </Box>
      </Box>

      {/* Summary Cards */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} sm={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <QuantumIcon sx={{ fontSize: 40, color: 'primary.main' }} />
                <Box>
                  <Typography variant="h4" sx={{ fontWeight: 400 }}>
                    {totalFindings}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    Total Crypto Findings
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <SecurityIcon sx={{ fontSize: 40, color: 'error.main' }} />
                <Box>
                  <Typography variant="h4" sx={{ fontWeight: 400 }}>
                    {quantumWeakFindings}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    Quantum-Weak Findings
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} sm={4}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                <QuantumIcon sx={{ fontSize: 40, color: 'secondary.main' }} />
                <Box>
                  <Typography variant="h4" sx={{ fontWeight: 400 }}>
                    {projectsWithFindings.length}
                  </Typography>
                  <Typography variant="body2" color="text.secondary">
                    Projects Analyzed
                  </Typography>
                </Box>
              </Box>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Projects List */}
      {projectsWithFindings.length === 0 ? (
        <Alert severity="info" sx={{ mb: 3 }}>
          No quantum crypto analysis found. Navigate to a project and run a crypto inventory scan to get started.
        </Alert>
      ) : (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
              Projects with Quantum Crypto Analysis
            </Typography>
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Project Name</TableCell>
                    <TableCell>Type</TableCell>
                    <TableCell>Platform</TableCell>
                    <TableCell>Total Findings</TableCell>
                    <TableCell>Quantum-Weak</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {projectsWithFindings.map((project) => {
                    const projectFindings = allFindings?.filter((f) => f.project_id === project.id) || []
                    const quantumWeak = projectFindings.filter((f) => f.quantum_readiness === 'quantum_weak').length

                    return (
                      <TableRow key={project.id} hover>
                        <TableCell>
                          <Typography variant="body2" sx={{ fontWeight: 500 }}>
                            {project.name}
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Chip label={project.project_type} size="small" />
                        </TableCell>
                        <TableCell>
                          <Chip label={project.platform_type} size="small" variant="outlined" />
                        </TableCell>
                        <TableCell>
                          <Typography variant="body2">{projectFindings.length}</Typography>
                        </TableCell>
                        <TableCell>
                          <Chip
                            label={quantumWeak}
                            size="small"
                            color={quantumWeak > 0 ? 'error' : 'success'}
                          />
                        </TableCell>
                        <TableCell align="right">
                          <Button
                            size="small"
                            variant="outlined"
                            endIcon={<ArrowForwardIcon />}
                            onClick={() => navigate(`/quantum-crypto/${project.id}`)}
                          >
                            View Analysis
                          </Button>
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </TableContainer>
          </CardContent>
        </Card>
      )}

      {/* All Projects (for running scans) */}
      {projects && projects.length > 0 && (
        <Card sx={{ mt: 3 }}>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
              All Projects
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              Select a project to run a crypto inventory scan or view existing analysis.
            </Typography>
            <Grid container spacing={2}>
              {projects.map((project) => (
                <Grid item xs={12} sm={6} md={4} key={project.id}>
                  <Card variant="outlined" sx={{ cursor: 'pointer', '&:hover': { borderColor: 'primary.main' } }}>
                    <CardContent>
                      <Typography variant="subtitle1" sx={{ fontWeight: 500, mb: 1 }}>
                        {project.name}
                      </Typography>
                      <Box sx={{ display: 'flex', gap: 1, mb: 2, flexWrap: 'wrap' }}>
                        <Chip label={project.project_type} size="small" />
                        <Chip label={project.platform_type} size="small" variant="outlined" />
                      </Box>
                      <Button
                        size="small"
                        variant="contained"
                        fullWidth
                        onClick={() => navigate(`/quantum-crypto/${project.id}`)}
                      >
                        Open Analysis
                      </Button>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </CardContent>
        </Card>
      )}
    </Box>
  )
}

