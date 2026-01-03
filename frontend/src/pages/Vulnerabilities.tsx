import { useQuery } from '@tanstack/react-query'
import { useNavigate, useSearchParams } from 'react-router-dom'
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
  TextField,
  InputAdornment,
  CircularProgress,
  Alert,
} from '@mui/material'
import { Search as SearchIcon } from '@mui/icons-material'
import { vulnerabilitiesApi, Vulnerability } from '../api/vulnerabilities'
import { useState } from 'react'

export default function Vulnerabilities() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const [search, setSearch] = useState('')

  const severity = searchParams.get('severity') || undefined
  const status = searchParams.get('status') || undefined

  const { data: vulnerabilities, isLoading } = useQuery({
    queryKey: ['vulnerabilities', severity, status],
    queryFn: () => vulnerabilitiesApi.list({ severity, status }),
  })

  const filteredVulns = vulnerabilities?.filter((v) =>
    v.title.toLowerCase().includes(search.toLowerCase()) ||
    v.description.toLowerCase().includes(search.toLowerCase())
  )

  const getSeverityColor = (severity: string) => {
    switch (severity) {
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
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography 
          variant="h4" 
          sx={{ 
            fontWeight: 400,
            fontSize: '1.875rem',
            letterSpacing: '-0.01em',
            color: 'text.primary',
            background: 'linear-gradient(135deg, #8B5CF6 0%, #EC4899 100%)',
            WebkitBackgroundClip: 'text',
            WebkitTextFillColor: 'transparent',
            backgroundClip: 'text',
            lineHeight: 1.4,
          }}
        >
          Vulnerabilities
        </Typography>
        <TextField
          placeholder="Search vulnerabilities..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          size="small"
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchIcon />
              </InputAdornment>
            ),
          }}
        />
      </Box>

      {filteredVulns && filteredVulns.length > 0 ? (
        <TableContainer component={Paper}>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Title</TableCell>
                <TableCell>Project</TableCell>
                <TableCell>Severity</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>CVSS</TableCell>
                <TableCell>Component</TableCell>
                <TableCell>Created</TableCell>
                <TableCell align="right">Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {filteredVulns.map((vuln) => (
                <TableRow key={vuln.id} hover>
                  <TableCell>
                    <Typography variant="subtitle2" sx={{ fontWeight: 400 }}>
                      {vuln.title}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {vuln.description?.substring(0, 100) || 'No description'}...
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Typography variant="body2" sx={{ fontWeight: 400 }}>
                      {vuln.project_name || 'Unknown Project'}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={vuln.severity}
                      size="small"
                      color={getSeverityColor(vuln.severity) as any}
                    />
                  </TableCell>
                  <TableCell>
                    <Chip label={vuln.status} size="small" variant="outlined" />
                  </TableCell>
                  <TableCell>
                    {vuln.cvss_score ? (
                      <Chip
                        label={vuln.cvss_score.toFixed(1)}
                        size="small"
                        color={vuln.cvss_score >= 9 ? 'error' : vuln.cvss_score >= 7 ? 'warning' : 'default'}
                      />
                    ) : (
                      'N/A'
                    )}
                  </TableCell>
                  <TableCell>{vuln.component || 'N/A'}</TableCell>
                  <TableCell>{new Date(vuln.created_at).toLocaleDateString()}</TableCell>
                  <TableCell align="right">
                    <Button
                      size="small"
                      onClick={() => navigate(`/vulnerabilities/${vuln.id}`)}
                    >
                      View Details
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      ) : (
        <Alert severity="info" sx={{ mt: 2 }}>
          <Typography variant="body1" gutterBottom>
            No vulnerabilities found
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {vulnerabilities && vulnerabilities.length === 0
              ? 'No vulnerabilities have been detected yet. Run security scans on your projects to discover vulnerabilities.'
              : 'No vulnerabilities match your search criteria. Try adjusting your filters.'}
          </Typography>
        </Alert>
      )}
    </Box>
  )
}

