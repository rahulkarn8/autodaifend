import { useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router-dom'
import {
  Box,
  Typography,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  Chip,
  Button,
  CircularProgress,
} from '@mui/material'
import { threatsApi, Threat } from '../api/threats'

export default function Threats() {
  const navigate = useNavigate()

  const { data: threats, isLoading } = useQuery({
    queryKey: ['threats'],
    queryFn: () => threatsApi.list(),
  })

  const getThreatLevelColor = (level: string) => {
    switch (level) {
      case 'critical':
        return 'error'
      case 'high':
        return 'warning'
      case 'medium':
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
      <Typography 
        variant="h4" 
        sx={{ 
          fontWeight: 400,
          fontSize: '1.875rem',
          letterSpacing: '-0.01em',
          mb: 3,
          color: 'text.primary',
          background: 'linear-gradient(135deg, #EC4899 0%, #8B5CF6 100%)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text',
          lineHeight: 1.4,
        }}
      >
        Threats
      </Typography>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Title</TableCell>
              <TableCell>Project</TableCell>
              <TableCell>Threat Level</TableCell>
              <TableCell>Risk Score</TableCell>
              <TableCell>Attack Vector</TableCell>
              <TableCell>Status</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {threats?.map((threat) => (
              <TableRow key={threat.id} hover>
                <TableCell>
                  <Typography variant="subtitle2" sx={{ fontWeight: 400 }}>
                    {threat.title}
                  </Typography>
                  <Typography variant="caption" color="text.secondary">
                    {threat.description.substring(0, 100)}...
                  </Typography>
                </TableCell>
                <TableCell>
                  <Typography variant="body2" sx={{ fontWeight: 400 }}>
                    {threat.project_name || 'Unknown Project'}
                  </Typography>
                </TableCell>
                <TableCell>
                  <Chip
                    label={threat.threat_level}
                    size="small"
                    color={getThreatLevelColor(threat.threat_level) as any}
                  />
                </TableCell>
                <TableCell>
                  {threat.risk_score ? (
                    <Chip
                      label={threat.risk_score.toFixed(2)}
                      size="small"
                      color={threat.risk_score >= 0.8 ? 'error' : threat.risk_score >= 0.6 ? 'warning' : 'default'}
                    />
                  ) : (
                    'N/A'
                  )}
                </TableCell>
                <TableCell>{threat.attack_vector || 'N/A'}</TableCell>
                <TableCell>
                  <Chip label={threat.status} size="small" variant="outlined" />
                </TableCell>
                <TableCell align="right">
                  <Button
                    size="small"
                    onClick={() => navigate(`/threats/${threat.id}`)}
                  >
                    View Details
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  )
}

