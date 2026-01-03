import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  Box,
  Typography,
  Card,
  CardContent,
  Grid,
  CircularProgress,
  Button,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  Chip,
  LinearProgress,
} from '@mui/material'
import { 
  Assessment as ReportIcon,
  CheckCircle,
  Cancel,
  Warning,
  TrendingUp,
  Shield,
} from '@mui/icons-material'
import { complianceApi } from '../api/compliance'
import { projectsApi } from '../api/projects'
import { useState } from 'react'

export default function Compliance() {
  const [searchParams] = useSearchParams()
  const projectId = searchParams.get('project_id')
  const [selectedProject, setSelectedProject] = useState<string | null>(projectId)

  const { data: projects } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const { data: scorecard, isLoading } = useQuery({
    queryKey: ['compliance-scorecard', selectedProject],
    queryFn: () => complianceApi.getScorecard(selectedProject!),
    enabled: !!selectedProject,
  })

  const { data: checks } = useQuery({
    queryKey: ['compliance-checks', selectedProject],
    queryFn: () => complianceApi.listChecks({ project_id: selectedProject || undefined }),
    enabled: !!selectedProject,
  })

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
            background: 'linear-gradient(135deg, #06B6D4 0%, #3B82F6 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text',
            lineHeight: 1.4,
          }}
        >
          Compliance
        </Typography>
        {selectedProject && (
          <Button
            variant="contained"
            startIcon={<ReportIcon />}
            onClick={() => window.open(`/reports?project_id=${selectedProject}`, '_blank')}
          >
            Generate Report
          </Button>
        )}
      </Box>

      {!selectedProject && projects && projects.length > 0 && (
        <Card 
          sx={{ 
            mb: 3,
            background: 'linear-gradient(135deg, rgba(6, 182, 212, 0.1) 0%, rgba(59, 130, 246, 0.1) 100%)',
            border: '1px solid rgba(6, 182, 212, 0.2)',
          }}
        >
          <CardContent>
            <Typography 
              variant="h6" 
              gutterBottom
              sx={{ 
                fontWeight: 500,
                color: 'text.primary',
                mb: 2,
              }}
            >
              Select a project to view compliance status
            </Typography>
            <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap', mt: 2 }}>
              {projects.map((project) => (
                <Button
                  key={project.id}
                  variant={selectedProject === project.id ? 'contained' : 'outlined'}
                  onClick={() => setSelectedProject(project.id)}
                  sx={{
                    borderRadius: 2,
                    textTransform: 'none',
                    fontWeight: selectedProject === project.id ? 500 : 400,
                    px: 3,
                    py: 1,
                  }}
                >
                  {project.name}
                </Button>
              ))}
            </Box>
          </CardContent>
        </Card>
      )}

      {scorecard && (
        <Grid container spacing={3} sx={{ mb: 3 }}>
          {Object.entries(scorecard.standards).map(([standard, data]) => {
            const complianceColor = data.compliance_percentage >= 80 ? '#10B981' : data.compliance_percentage >= 50 ? '#F59E0B' : '#EF4444'
            const bgGradient = data.compliance_percentage >= 80 
              ? 'linear-gradient(135deg, rgba(16, 185, 129, 0.1) 0%, rgba(6, 182, 212, 0.1) 100%)'
              : data.compliance_percentage >= 50
              ? 'linear-gradient(135deg, rgba(245, 158, 11, 0.1) 0%, rgba(6, 182, 212, 0.1) 100%)'
              : 'linear-gradient(135deg, rgba(239, 68, 68, 0.1) 0%, rgba(139, 92, 246, 0.1) 100%)'
            
            return (
              <Grid item xs={12} md={6} key={standard}>
                <Card
                  sx={{
                    height: '100%',
                    background: bgGradient,
                    border: `1px solid ${complianceColor}40`,
                    transition: 'all 0.3s ease',
                    '&:hover': {
                      transform: 'translateY(-2px)',
                      boxShadow: `0 8px 16px ${complianceColor}20`,
                      borderColor: `${complianceColor}60`,
                    },
                  }}
                >
                  <CardContent>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 2 }}>
                      <Shield sx={{ color: complianceColor, fontSize: 28 }} />
                      <Typography 
                        variant="h6" 
                        sx={{ 
                          fontWeight: 600,
                          color: 'text.primary',
                          fontSize: '1.125rem',
                        }}
                      >
                        {standard.replace(/_/g, ' ').toUpperCase()}
                      </Typography>
                    </Box>
                    <Box sx={{ mt: 3 }}>
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                        <Typography variant="body2" sx={{ fontWeight: 500, color: 'text.secondary' }}>
                          Compliance Score
                        </Typography>
                        <Typography 
                          variant="h5" 
                          sx={{ 
                            fontWeight: 600,
                            color: complianceColor,
                            fontSize: '1.75rem',
                          }}
                        >
                          {data.compliance_percentage.toFixed(1)}%
                        </Typography>
                      </Box>
                      <LinearProgress
                        variant="determinate"
                        value={data.compliance_percentage}
                        sx={{ 
                          height: 10, 
                          borderRadius: 5,
                          backgroundColor: 'rgba(148, 163, 184, 0.2)',
                          '& .MuiLinearProgress-bar': {
                            backgroundColor: complianceColor,
                            borderRadius: 5,
                          },
                        }}
                      />
                    </Box>
                    <Grid container spacing={2} sx={{ mt: 3 }}>
                      <Grid item xs={4}>
                        <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, bgcolor: 'rgba(16, 185, 129, 0.1)' }}>
                          <CheckCircle sx={{ color: '#10B981', fontSize: 24, mb: 0.5 }} />
                          <Typography variant="h5" sx={{ fontWeight: 400, color: '#10B981', mb: 0.5 }}>
                            {data.compliant}
                          </Typography>
                          <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.75rem' }}>
                            Compliant
                          </Typography>
                        </Box>
                      </Grid>
                      <Grid item xs={4}>
                        <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, bgcolor: 'rgba(239, 68, 68, 0.1)' }}>
                          <Cancel sx={{ color: '#8B5CF6', fontSize: 24, mb: 0.5 }} />
                          <Typography variant="h5" sx={{ fontWeight: 400, color: '#8B5CF6', mb: 0.5 }}>
                            {data.non_compliant}
                          </Typography>
                          <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.75rem' }}>
                            Non-Compliant
                          </Typography>
                        </Box>
                      </Grid>
                      <Grid item xs={4}>
                        <Box sx={{ textAlign: 'center', p: 1.5, borderRadius: 2, bgcolor: 'rgba(245, 158, 11, 0.1)' }}>
                          <Warning sx={{ color: '#06B6D4', fontSize: 24, mb: 0.5 }} />
                          <Typography variant="h5" sx={{ fontWeight: 400, color: '#06B6D4', mb: 0.5 }}>
                            {data.partial}
                          </Typography>
                          <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.75rem' }}>
                            Partial
                          </Typography>
                        </Box>
                      </Grid>
                    </Grid>
                  </CardContent>
                </Card>
              </Grid>
            )
          })}
        </Grid>
      )}

      {checks && checks.length > 0 && (
        <Card
          sx={{
            border: '1px solid rgba(6, 182, 212, 0.2)',
            background: 'linear-gradient(135deg, rgba(6, 182, 212, 0.05) 0%, rgba(59, 130, 246, 0.05) 100%)',
          }}
        >
          <CardContent>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 3 }}>
              <TrendingUp sx={{ color: '#06B6D4', fontSize: 24 }} />
              <Typography 
                variant="h6" 
                sx={{ 
                  fontWeight: 600,
                  color: 'text.primary',
                  fontSize: '1.125rem',
                }}
              >
                Compliance Checks
              </Typography>
            </Box>
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary' }}>Standard</TableCell>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary' }}>Clause</TableCell>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary' }}>Status</TableCell>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary' }}>Score</TableCell>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary' }}>Gaps</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {checks.map((check) => {
                    const statusColor = check.status === 'compliant' 
                      ? '#10B981' 
                      : check.status === 'non_compliant' 
                      ? '#8B5CF6' 
                      : '#06B6D4'
                    const scoreColor = check.compliance_score >= 0.8 
                      ? '#10B981' 
                      : check.compliance_score >= 0.5 
                      ? '#06B6D4' 
                      : '#8B5CF6'
                    
                    return (
                      <TableRow 
                        key={check.id}
                        sx={{
                          '&:hover': {
                            bgcolor: 'rgba(6, 182, 212, 0.05)',
                          },
                        }}
                      >
                        <TableCell sx={{ fontWeight: 500 }}>
                          {check.clause_mapping?.standard || 'N/A'}
                        </TableCell>
                        <TableCell sx={{ color: 'text.secondary' }}>
                          {check.clause_mapping?.clause_id || 'N/A'}
                        </TableCell>
                        <TableCell>
                          <Chip
                            label={check.status.replace(/_/g, ' ').toUpperCase()}
                            size="small"
                            sx={{
                              backgroundColor: `${statusColor}20`,
                              color: statusColor,
                              fontWeight: 500,
                              border: `1px solid ${statusColor}40`,
                            }}
                          />
                        </TableCell>
                        <TableCell>
                          <Typography 
                            variant="body2" 
                            sx={{ 
                              fontWeight: 600,
                              color: scoreColor,
                            }}
                          >
                            {(check.compliance_score * 100).toFixed(1)}%
                          </Typography>
                        </TableCell>
                        <TableCell>
                          <Chip
                            label={check.gaps?.length || 0}
                            size="small"
                            sx={{
                              backgroundColor: check.gaps?.length ? 'rgba(139, 92, 246, 0.1)' : 'rgba(16, 185, 129, 0.1)',
                              color: check.gaps?.length ? '#8B5CF6' : '#10B981',
                              fontWeight: 500,
                            }}
                          />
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
    </Box>
  )
}

