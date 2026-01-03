import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  CircularProgress,
  Chip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Button,
  Divider,
  Paper,
} from '@mui/material'
import {
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts'
import {
  Dashboard as DashboardIcon,
  Dangerous,
  ReportProblem,
  GppBad,
  TrendingUp,
  Assessment,
  Public as GlobalIcon,
  CalendarToday as CalendarIcon,
  Close as CloseIcon,
  OpenInNew as OpenInNewIcon,
} from '@mui/icons-material'
import { projectsApi } from '../api/projects'
import { vulnerabilitiesApi } from '../api/vulnerabilities'
import { threatsApi } from '../api/threats'
import RiskHeatmap from '../components/RiskHeatmap'
import { useNavigate } from 'react-router-dom'

export default function Dashboard() {
  const navigate = useNavigate()
  const [selectedThreat, setSelectedThreat] = useState<any>(null)
  const [threatDialogOpen, setThreatDialogOpen] = useState(false)

  const { data: projects, isLoading: projectsLoading, error: projectsError } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
    retry: 1,
    onError: (error) => {
      console.error('Error loading projects:', error)
    },
  })

  const { data: vulnerabilities, isLoading: vulnsLoading, error: vulnsError } = useQuery({
    queryKey: ['vulnerabilities'],
    queryFn: () => vulnerabilitiesApi.list(),
    retry: 1,
    onError: (error) => {
      console.error('Error loading vulnerabilities:', error)
    },
  })

  const { data: threats, isLoading: threatsLoading, error: threatsError } = useQuery({
    queryKey: ['threats'],
    queryFn: () => threatsApi.list(),
    retry: 1,
    onError: (error) => {
      console.error('Error loading threats:', error)
    },
  })

  const { data: globalThreats, isLoading: globalThreatsLoading, error: globalThreatsError } = useQuery({
    queryKey: ['global-threats'],
    queryFn: () => threatsApi.getGlobalThreats({ limit: 50, force_refresh: false }), // Changed to false to avoid constant refetching
    retry: 2,
    refetchInterval: 3600000, // Refetch every hour
    staleTime: 1800000, // Consider data stale after 30 minutes
  })

  const criticalVulns = vulnerabilities?.filter((v) => v?.severity === 'critical').length || 0
  const highVulns = vulnerabilities?.filter((v) => v?.severity === 'high').length || 0
  const criticalThreats = threats?.filter((t) => t?.threat_level === 'critical').length || 0

  // Process global threats data for graphs
  const globalThreatsData = useMemo(() => {
    if (!globalThreats?.threats) return null

    const threats = globalThreats.threats

    // Severity distribution for pie chart
    const severityCounts = threats.reduce((acc: any, threat: any) => {
      const severity = threat.severity || 'unknown'
      acc[severity] = (acc[severity] || 0) + 1
      return acc
    }, {})

    const severityData = [
      { name: 'Critical', value: severityCounts.critical || 0, color: '#8B5CF6' },
      { name: 'High', value: severityCounts.high || 0, color: '#06B6D4' },
      { name: 'Medium', value: severityCounts.medium || 0, color: '#3B82F6' },
      { name: 'Low', value: severityCounts.low || 0, color: '#10B981' },
    ].filter(item => item.value > 0)

    // Category distribution for bar chart
    const categoryCounts = threats.reduce((acc: any, threat: any) => {
      const category = threat.category || 'Other'
      acc[category] = (acc[category] || 0) + 1
      return acc
    }, {})

    const categoryData = Object.entries(categoryCounts)
      .map(([name, value]) => ({ name, value: value as number }))
      .sort((a, b) => b.value - a.value)
      .slice(0, 8)

    // Threats over time (last 30 days)
    const now = new Date()
    const daysAgo = Array.from({ length: 30 }, (_, i) => {
      const date = new Date(now)
      date.setDate(date.getDate() - (29 - i))
      return date.toISOString().split('T')[0]
    })

    const timeData = daysAgo.map(date => {
      const count = threats.filter((threat: any) => {
        const pubDate = threat.published_date?.split('T')[0]
        return pubDate === date
      }).length
      return { date: new Date(date).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }), count }
    })

    // CVSS score distribution
    const cvssRanges = [
      { range: '0.0-3.9', min: 0, max: 3.9, label: 'Low (0-3.9)' },
      { range: '4.0-6.9', min: 4, max: 6.9, label: 'Medium (4-6.9)' },
      { range: '7.0-8.9', min: 7, max: 8.9, label: 'High (7-8.9)' },
      { range: '9.0-10.0', min: 9, max: 10, label: 'Critical (9-10)' },
    ]

    const cvssData = cvssRanges.map(range => {
      const count = threats.filter((threat: any) => {
        const score = threat.cvss_score
        return score >= range.min && score <= range.max
      }).length
      return { range: range.label, count }
    })

    return {
      severityData,
      categoryData,
      timeData,
      cvssData,
    }
  }, [globalThreats])

  const stats = [
    {
      title: 'Total Projects',
      value: projects?.length || 0,
      icon: <DashboardIcon sx={{ fontSize: 40 }} />,
      color: 'primary',
      iconColor: '#3B82F6',
      bgColor: 'rgba(59, 130, 246, 0.15)',
      onClick: () => navigate('/projects'),
    },
    {
      title: 'Critical Vulnerabilities',
      value: criticalVulns,
      icon: <Dangerous sx={{ fontSize: 40 }} />,
      color: 'error',
      iconColor: '#8B5CF6',
      bgColor: 'rgba(139, 92, 246, 0.15)',
      onClick: () => navigate('/vulnerabilities?severity=critical'),
    },
    {
      title: 'High Vulnerabilities',
      value: highVulns,
      icon: <ReportProblem sx={{ fontSize: 40 }} />,
      color: 'warning',
      iconColor: '#06B6D4',
      bgColor: 'rgba(6, 182, 212, 0.15)',
      onClick: () => navigate('/vulnerabilities?severity=high'),
    },
    {
      title: 'Critical Threats',
      value: criticalThreats,
      icon: <GppBad sx={{ fontSize: 40 }} />,
      color: 'error',
      iconColor: '#EC4899',
      bgColor: 'rgba(236, 72, 153, 0.15)',
      onClick: () => navigate('/threats?threat_level=critical'),
    },
  ]

  if (projectsLoading || vulnsLoading || threatsLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '60vh' }}>
        <CircularProgress />
      </Box>
    )
  }

  // Handle errors gracefully - show dashboard even if some data fails
  const hasError = projectsError || vulnsError || threatsError

  return (
    <Box>
      <Typography 
        variant="h4" 
        gutterBottom 
        sx={{ 
          mb: 3,
          fontWeight: 400,
          fontSize: '1.875rem',
          letterSpacing: '-0.01em',
          color: 'text.primary',
          background: 'linear-gradient(135deg, #3B82F6 0%, #8B5CF6 100%)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text',
          lineHeight: 1.4,
        }}
      >
        Dashboard
      </Typography>

      {hasError && (
        <Box sx={{ mb: 2, p: 2, bgcolor: 'error.light', borderRadius: 1 }}>
          <Typography variant="body2" color="error.dark">
            Some data failed to load. Showing available information.
          </Typography>
        </Box>
      )}

      <Grid container spacing={3} sx={{ mb: 4 }}>
        {stats.map((stat, index) => (
          <Grid item xs={12} sm={6} md={3} key={index}>
            <Card
              sx={{
                height: '100%',
                cursor: 'pointer',
                transition: 'all 0.2s ease',
                backgroundColor: '#1E293B',
                border: '1px solid rgba(148, 163, 184, 0.08)',
                '&:hover': {
                  transform: 'translateY(-2px)',
                  boxShadow: '0 4px 12px rgba(0, 0, 0, 0.15)',
                  borderColor: 'rgba(148, 163, 184, 0.2)',
                },
              }}
              onClick={stat.onClick}
            >
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <Box>
                    <Typography color="text.secondary" gutterBottom variant="body2">
                      {stat.title}
                    </Typography>
                    <Typography variant="h4" component="div" sx={{ fontWeight: 400 }}>
                      {stat.value}
                    </Typography>
                  </Box>
                  <Box 
                    sx={{ 
                      color: stat.iconColor || `${stat.color}.main`,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      width: 64,
                      height: 64,
                      borderRadius: '16px',
                      backgroundColor: stat.bgColor || `${stat.color === 'primary' ? 'rgba(59, 130, 246, 0.1)' : stat.color === 'error' ? 'rgba(239, 68, 68, 0.1)' : 'rgba(245, 158, 11, 0.1)'}`,
                      transition: 'all 0.3s ease',
                      '&:hover': {
                        transform: 'scale(1.1)',
                        backgroundColor: stat.bgColor?.replace('0.15', '0.25') || `${stat.color === 'primary' ? 'rgba(59, 130, 246, 0.2)' : stat.color === 'error' ? 'rgba(239, 68, 68, 0.2)' : 'rgba(245, 158, 11, 0.2)'}`,
                      },
                    }}
                  >
                    {stat.icon}
                  </Box>
                </Box>
              </CardContent>
            </Card>
          </Grid>
        ))}
      </Grid>

      {projects && projects.length > 0 ? (
        <>
          <Grid container spacing={3}>
            <Grid item xs={12} md={8}>
              <Card>
                <CardContent>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                    Risk Heatmap
                  </Typography>
                  {vulnerabilities ? (
                    <RiskHeatmap projects={projects} vulnerabilities={vulnerabilities} />
                  ) : (
                    <Box sx={{ p: 4, textAlign: 'center' }}>
                      <Typography variant="body2" color="text.secondary">
                        No vulnerability data available
                      </Typography>
                    </Box>
                  )}
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={12} md={4}>
              <Card>
                <CardContent>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'primary.main', mb: 2 }}>
                    Recent Projects
                  </Typography>
                  <Box sx={{ mt: 2 }}>
                    {projects.slice(0, 5).map((project) => (
                      <Box
                        key={project.id}
                        sx={{
                          p: 2,
                          mb: 1,
                          bgcolor: 'background.default',
                          borderRadius: 1,
                          cursor: 'pointer',
                          '&:hover': { bgcolor: 'action.hover' },
                        }}
                        onClick={() => navigate(`/projects/${project.id}`)}
                      >
                        <Typography variant="subtitle2" sx={{ fontWeight: 400 }}>
                          {project.name}
                        </Typography>
                        <Box sx={{ display: 'flex', gap: 1, mt: 1 }}>
                          <Chip label={project.project_type} size="small" />
                          <Chip label={project.platform_type} size="small" variant="outlined" />
                        </Box>
                      </Box>
                    ))}
                  </Box>
                </CardContent>
              </Card>
            </Grid>
          </Grid>

          {/* Global Threats Cards - Below Heatmap */}
          {globalThreatsLoading && (
            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Box sx={{ display: 'flex', justifyContent: 'center', alignItems: 'center', p: 2 }}>
                  <CircularProgress size={24} />
                  <Typography variant="body2" sx={{ ml: 2, color: 'text.secondary' }}>
                    Loading global threats...
                  </Typography>
                </Box>
              </CardContent>
            </Card>
          )}
          {globalThreatsError && (
            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Typography variant="body2" sx={{ color: 'error.main' }}>
                  Error loading global threats: {globalThreatsError instanceof Error ? globalThreatsError.message : 'Unknown error'}
                </Typography>
              </CardContent>
            </Card>
          )}
          {!globalThreatsLoading && !globalThreatsError && globalThreats?.threats && globalThreats.threats.length > 0 && (
            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 2 }}>
                  <GlobalIcon sx={{ color: '#8B5CF6', fontSize: 24 }} />
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'text.primary', mb: 0 }}>
                    Latest Global Threats
                  </Typography>
                </Box>
                {globalThreatsLoading ? (
                  <Box sx={{ display: 'flex', justifyContent: 'center', p: 2 }}>
                    <CircularProgress size={24} />
                  </Box>
                ) : (
                  <Grid container spacing={2}>
                    {globalThreats.threats.slice(0, 6).map((threat, index) => (
                      <Grid item xs={12} sm={6} md={4} key={threat.id || index}>
                        <Box
                          onClick={() => {
                            setSelectedThreat(threat)
                            setThreatDialogOpen(true)
                          }}
                          sx={{
                            p: 2,
                            bgcolor: 'background.default',
                            borderRadius: 1,
                            border: '1px solid rgba(148, 163, 184, 0.1)',
                            transition: 'all 0.2s ease',
                            height: '100%',
                            cursor: 'pointer',
                            '&:hover': {
                              borderColor: 'rgba(139, 92, 246, 0.3)',
                              bgcolor: 'rgba(139, 92, 246, 0.05)',
                              transform: 'translateY(-2px)',
                              boxShadow: '0 4px 12px rgba(139, 92, 246, 0.15)',
                            },
                          }}
                        >
                          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', mb: 1 }}>
                            <Typography 
                              variant="subtitle2" 
                              sx={{ 
                                fontWeight: 500,
                                color: 'text.primary',
                                fontSize: '0.875rem',
                                lineHeight: 1.3,
                                flex: 1,
                                mr: 1,
                              }}
                            >
                              {threat.title}
                            </Typography>
                            <Chip
                              label={threat.severity}
                              size="small"
                              sx={{
                                height: 20,
                                fontSize: '0.7rem',
                                backgroundColor: threat.severity === 'critical' 
                                  ? 'rgba(139, 92, 246, 0.2)' 
                                  : threat.severity === 'high'
                                  ? 'rgba(6, 182, 212, 0.2)'
                                  : 'rgba(148, 163, 184, 0.2)',
                                color: threat.severity === 'critical'
                                  ? '#8B5CF6'
                                  : threat.severity === 'high'
                                  ? '#06B6D4'
                                  : 'text.secondary',
                                fontWeight: 500,
                              }}
                            />
                          </Box>
                          <Typography 
                            variant="caption" 
                            sx={{ 
                              color: 'text.secondary',
                              fontSize: '0.75rem',
                              display: 'block',
                              mb: 1,
                              lineHeight: 1.4,
                            }}
                          >
                            {threat.description.substring(0, 100)}...
                          </Typography>
                          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', mt: 1 }}>
                            <CalendarIcon sx={{ fontSize: 12, color: 'text.secondary' }} />
                            <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.7rem' }}>
                              {new Date(threat.published_date).toLocaleDateString()}
                            </Typography>
                            {threat.source && (
                              <>
                                <Typography variant="caption" sx={{ color: 'text.secondary', mx: 0.5 }}>•</Typography>
                                <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.7rem' }}>
                                  {threat.source}
                                </Typography>
                              </>
                            )}
                          </Box>
                        </Box>
                      </Grid>
                    ))}
                  </Grid>
                )}
                {globalThreats?.fetched_at && (
                  <Box sx={{ mt: 2, textAlign: 'center' }}>
                    <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.75rem' }}>
                      Updated: {new Date(globalThreats.fetched_at).toLocaleTimeString()}
                    </Typography>
                  </Box>
                )}
              </CardContent>
            </Card>
          )}
          {!globalThreatsLoading && !globalThreatsError && (!globalThreats?.threats || globalThreats.threats.length === 0) && (
            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 2 }}>
                  <GlobalIcon sx={{ color: '#8B5CF6', fontSize: 24 }} />
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'text.primary', mb: 0 }}>
                    Latest Global Threats
                  </Typography>
                </Box>
                <Typography variant="body2" sx={{ color: 'text.secondary', textAlign: 'center', p: 2 }}>
                  No global threats available at this time. The system is fetching the latest threat intelligence from NVD.
                </Typography>
                {globalThreats && (
                  <Box sx={{ mt: 1, textAlign: 'center' }}>
                    <Typography variant="caption" sx={{ color: 'text.secondary', fontSize: '0.75rem' }}>
                      Source: {globalThreats.source || 'NVD API'} | 
                      Last checked: {globalThreats.fetched_at ? new Date(globalThreats.fetched_at).toLocaleTimeString() : 'Never'}
                    </Typography>
                  </Box>
                )}
              </CardContent>
            </Card>
          )}

          {/* Global Threats Analytics Graphs - Below Global Threats Cards */}
          {globalThreatsData && globalThreats?.threats && globalThreats.threats.length > 0 && (
            <Box sx={{ mt: 3 }}>
              <Typography 
                variant="h6" 
                gutterBottom 
                sx={{ 
                  mb: 2,
                  fontWeight: 500,
                  fontSize: '1.25rem',
                  letterSpacing: '-0.01em',
                  color: 'text.primary',
                  background: 'linear-gradient(135deg, #8B5CF6 0%, #EC4899 100%)',
                  WebkitBackgroundClip: 'text',
                  WebkitTextFillColor: 'transparent',
                  backgroundClip: 'text',
                }}
              >
                Automotive Global Threat Analytics
              </Typography>
              <Grid container spacing={2}>
            {/* Severity Distribution Pie Chart */}
            <Grid item xs={12} md={6}>
              <Card sx={{ height: '100%' }}>
                <CardContent sx={{ pb: 2 }}>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, mb: 1.5 }}>
                    Threat Severity Distribution
                  </Typography>
                  {globalThreatsData.severityData.length > 0 ? (
                    <ResponsiveContainer width="100%" height={250}>
                      <PieChart>
                        <Pie
                          data={globalThreatsData.severityData}
                          cx="50%"
                          cy="50%"
                          labelLine={false}
                          label={({ name, percent }) => `${name}: ${(percent * 100).toFixed(0)}%`}
                          outerRadius={80}
                          fill="#8884d8"
                          dataKey="value"
                        >
                          {globalThreatsData.severityData.map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={entry.color} />
                          ))}
                        </Pie>
                        <Tooltip 
                          contentStyle={{ 
                            backgroundColor: '#1A1A1A', 
                            border: '1px solid rgba(139, 92, 246, 0.3)',
                            borderRadius: '8px',
                            color: '#E0E0E0'
                          }} 
                        />
                        <Legend 
                          wrapperStyle={{ color: '#E0E0E0', fontSize: '11px' }}
                          iconSize={10}
                        />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', p: 4 }}>
                      No severity data available
                    </Typography>
                  )}
                </CardContent>
              </Card>
            </Grid>

            {/* CVSS Score Distribution */}
            <Grid item xs={12} md={6}>
              <Card sx={{ height: '100%' }}>
                <CardContent sx={{ pb: 2 }}>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, mb: 1.5 }}>
                    CVSS Score Distribution
                  </Typography>
                  {globalThreatsData.cvssData.some(d => d.count > 0) ? (
                    <ResponsiveContainer width="100%" height={250}>
                      <BarChart data={globalThreatsData.cvssData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(74, 144, 226, 0.2)" />
                        <XAxis 
                          dataKey="range" 
                          tick={{ fill: '#A0A0A0', fontSize: 10 }}
                          angle={-15}
                          textAnchor="end"
                          height={50}
                        />
                        <YAxis tick={{ fill: '#A0A0A0', fontSize: 11 }} />
                        <Tooltip 
                          contentStyle={{ 
                            backgroundColor: '#1A1A1A', 
                            border: '1px solid rgba(139, 92, 246, 0.3)',
                            borderRadius: '8px',
                            color: '#E0E0E0'
                          }} 
                        />
                        <Bar dataKey="count" fill="#8B5CF6" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', p: 4 }}>
                      No CVSS score data available
                    </Typography>
                  )}
                </CardContent>
              </Card>
            </Grid>

            {/* Threats Over Time */}
            <Grid item xs={12} md={6}>
              <Card sx={{ height: '100%' }}>
                <CardContent sx={{ pb: 2 }}>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, mb: 1.5 }}>
                    Threats Published Over Time (Last 30 Days)
                  </Typography>
                  {globalThreatsData.timeData.some(d => d.count > 0) ? (
                    <ResponsiveContainer width="100%" height={250}>
                      <LineChart data={globalThreatsData.timeData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(74, 144, 226, 0.2)" />
                        <XAxis 
                          dataKey="date" 
                          tick={{ fill: '#A0A0A0', fontSize: 9 }}
                          angle={-45}
                          textAnchor="end"
                          height={70}
                          interval="preserveStartEnd"
                        />
                        <YAxis tick={{ fill: '#A0A0A0', fontSize: 11 }} />
                        <Tooltip 
                          contentStyle={{ 
                            backgroundColor: '#1A1A1A', 
                            border: '1px solid rgba(139, 92, 246, 0.3)',
                            borderRadius: '8px',
                            color: '#E0E0E0'
                          }} 
                        />
                        <Line 
                          type="monotone" 
                          dataKey="count" 
                          stroke="#06B6D4" 
                          strokeWidth={2}
                          dot={{ fill: '#06B6D4', r: 3 }}
                          activeDot={{ r: 5 }}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  ) : (
                    <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', p: 4 }}>
                      No time series data available
                    </Typography>
                  )}
                </CardContent>
              </Card>
            </Grid>

            {/* Threat Categories */}
            <Grid item xs={12} md={6}>
              <Card sx={{ height: '100%' }}>
                <CardContent sx={{ pb: 2 }}>
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, mb: 1.5 }}>
                    Threat Categories
                  </Typography>
                  {globalThreatsData.categoryData.length > 0 ? (
                    <ResponsiveContainer width="100%" height={250}>
                      <BarChart data={globalThreatsData.categoryData} layout="vertical">
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(74, 144, 226, 0.2)" />
                        <XAxis type="number" tick={{ fill: '#A0A0A0', fontSize: 11 }} />
                        <YAxis 
                          dataKey="name" 
                          type="category" 
                          tick={{ fill: '#A0A0A0', fontSize: 10 }}
                          width={100}
                        />
                        <Tooltip 
                          contentStyle={{ 
                            backgroundColor: '#1A1A1A', 
                            border: '1px solid rgba(139, 92, 246, 0.3)',
                            borderRadius: '8px',
                            color: '#E0E0E0'
                          }} 
                        />
                        <Bar dataKey="value" fill="#3B82F6" radius={[0, 6, 6, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <Typography variant="body2" color="text.secondary" sx={{ textAlign: 'center', p: 4 }}>
                      No category data available
                    </Typography>
                  )}
                </CardContent>
              </Card>
            </Grid>
          </Grid>
        </Box>
        )}
        </>
      ) : (
        <Card>
          <CardContent>
            <Typography variant="body1" color="text.secondary" sx={{ textAlign: 'center', p: 4 }}>
              No projects found. Create a project to get started.
            </Typography>
          </CardContent>
        </Card>
      )}

      {/* Global Threat Detail Dialog */}
      <Dialog
        open={threatDialogOpen}
        onClose={() => setThreatDialogOpen(false)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <GlobalIcon sx={{ color: '#8B5CF6' }} />
              <Typography variant="h6" sx={{ fontWeight: 400 }}>
                {selectedThreat?.title || 'Global Threat Details'}
              </Typography>
            </Box>
            <Button
              onClick={() => setThreatDialogOpen(false)}
              sx={{ minWidth: 'auto', p: 0.5 }}
            >
              <CloseIcon />
            </Button>
          </Box>
        </DialogTitle>
        <DialogContent>
          {selectedThreat && (
            <Box>
              <Box sx={{ display: 'flex', gap: 1, mb: 2, flexWrap: 'wrap' }}>
                <Chip
                  label={selectedThreat.severity}
                  size="small"
                  sx={{
                    backgroundColor: selectedThreat.severity === 'critical' 
                      ? 'rgba(139, 92, 246, 0.2)' 
                      : selectedThreat.severity === 'high'
                      ? 'rgba(6, 182, 212, 0.2)'
                      : 'rgba(148, 163, 184, 0.2)',
                    color: selectedThreat.severity === 'critical'
                      ? '#8B5CF6'
                      : selectedThreat.severity === 'high'
                      ? '#06B6D4'
                      : 'text.secondary',
                    fontWeight: 500,
                  }}
                />
                {selectedThreat.cvss_score && (
                  <Chip
                    label={`CVSS: ${selectedThreat.cvss_score.toFixed(1)}`}
                    size="small"
                  />
                )}
                {selectedThreat.cwe_id && (
                  <Chip
                    label={selectedThreat.cwe_id}
                    size="small"
                    variant="outlined"
                  />
                )}
                {selectedThreat.category && (
                  <Chip
                    label={selectedThreat.category}
                    size="small"
                    variant="outlined"
                  />
                )}
              </Box>

              <Divider sx={{ my: 2 }} />

              <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                CVE ID
              </Typography>
              <Typography variant="body1" sx={{ mb: 2, fontFamily: 'monospace' }}>
                {selectedThreat.id}
              </Typography>

              <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                Description
              </Typography>
              <Typography variant="body1" sx={{ mb: 2 }}>
                {selectedThreat.description}
              </Typography>

              <Grid container spacing={2} sx={{ mt: 1 }}>
                {selectedThreat.affected_components && selectedThreat.affected_components.length > 0 && (
                  <Grid item xs={12} md={6}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                      Affected Components
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                      {selectedThreat.affected_components.map((component: string, idx: number) => (
                        <Chip key={idx} label={component} size="small" />
                      ))}
                    </Box>
                  </Grid>
                )}

                {selectedThreat.affected_vendors && selectedThreat.affected_vendors.length > 0 && (
                  <Grid item xs={12} md={6}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                      Affected Vendors
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                      {selectedThreat.affected_vendors.map((vendor: string, idx: number) => (
                        <Chip key={idx} label={vendor} size="small" variant="outlined" />
                      ))}
                    </Box>
                  </Grid>
                )}

                {selectedThreat.attack_vector && (
                  <Grid item xs={12} md={6}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                      Attack Vector
                    </Typography>
                    <Chip label={selectedThreat.attack_vector} size="small" />
                  </Grid>
                )}

                <Grid item xs={12} md={6}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                    Published Date
                  </Typography>
                  <Typography variant="body2">
                    {new Date(selectedThreat.published_date).toLocaleString()}
                  </Typography>
                </Grid>

                <Grid item xs={12} md={6}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 500, mb: 1, color: 'text.secondary' }}>
                    Source
                  </Typography>
                  <Typography variant="body2">
                    {selectedThreat.source}
                  </Typography>
                </Grid>
              </Grid>

              {selectedThreat.id && selectedThreat.id.startsWith('CVE-') && (
                <>
                  <Divider sx={{ my: 2 }} />
                  <Button
                    variant="outlined"
                    startIcon={<OpenInNewIcon />}
                    onClick={() => {
                      window.open(`https://nvd.nist.gov/vuln/detail/${selectedThreat.id}`, '_blank')
                    }}
                    sx={{ mt: 1 }}
                  >
                    View on NVD
                  </Button>
                </>
              )}
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setThreatDialogOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

