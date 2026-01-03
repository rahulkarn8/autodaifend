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
  CircularProgress,
  Button,
  IconButton,
} from '@mui/material'
import { Visibility as ViewIcon } from '@mui/icons-material'
import { remediationsApi } from '../api/remediations'
import { useSnackbar } from 'notistack'

export default function Remediations() {
  const { enqueueSnackbar } = useSnackbar()
  const navigate = useNavigate()

  const { data: remediations, isLoading } = useQuery({
    queryKey: ['remediations'],
    queryFn: () => remediationsApi.list(),
  })

  const handleApply = async (id: string) => {
    try {
      await remediationsApi.apply(id)
      enqueueSnackbar('Remediation applied successfully', { variant: 'success' })
    } catch (error) {
      enqueueSnackbar('Failed to apply remediation', { variant: 'error' })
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
          background: 'linear-gradient(135deg, #0EA5E9 0%, #06B6D4 100%)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text',
          lineHeight: 1.4,
        }}
      >
        Remediations
      </Typography>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Type</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Auto Generated</TableCell>
              <TableCell>Verification</TableCell>
              <TableCell>Created</TableCell>
              <TableCell align="right">Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {remediations?.map((remediation) => (
              <TableRow key={remediation.id} hover>
                <TableCell>
                  <Chip label={remediation.remediation_type} size="small" />
                </TableCell>
                <TableCell>
                  <Chip
                    label={remediation.status}
                    size="small"
                    color={
                      remediation.status === 'verified'
                        ? 'success'
                        : remediation.status === 'failed'
                        ? 'error'
                        : 'default'
                    }
                  />
                </TableCell>
                <TableCell>
                  {remediation.auto_generated ? (
                    <Chip label="Yes" size="small" color="info" />
                  ) : (
                    <Chip label="No" size="small" variant="outlined" />
                  )}
                </TableCell>
                <TableCell>
                  {remediation.verification_passed !== undefined ? (
                    <Chip
                      label={remediation.verification_passed ? 'Passed' : 'Failed'}
                      size="small"
                      color={remediation.verification_passed ? 'success' : 'error'}
                    />
                  ) : (
                    'N/A'
                  )}
                </TableCell>
                <TableCell>
                  {new Date(remediation.created_at).toLocaleDateString()}
                </TableCell>
                <TableCell align="right">
                  <IconButton
                    size="small"
                    onClick={() => navigate(`/remediations/${remediation.id}`)}
                    title="View Details"
                  >
                    <ViewIcon />
                  </IconButton>
                  {remediation.status === 'generated' && (
                    <Button
                      size="small"
                      variant="contained"
                      onClick={() => handleApply(remediation.id)}
                      sx={{ ml: 1 }}
                    >
                      Apply
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  )
}

