import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams, useNavigate } from 'react-router-dom'
import {
  Box,
  Typography,
  Card,
  CardContent,
  Chip,
  Button,
  CircularProgress,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
} from '@mui/material'
import { ArrowBack as BackIcon, Delete as DeleteIcon } from '@mui/icons-material'
import { scansApi } from '../api/scans'
import { useSnackbar } from 'notistack'

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()

  const { data: scan, isLoading: scanLoading } = useQuery({
    queryKey: ['scan', id],
    queryFn: () => scansApi.get(id!),
    enabled: !!id,
  })

  const { data: results, isLoading: resultsLoading } = useQuery({
    queryKey: ['scan-results', id],
    queryFn: () => scansApi.getResults(id!),
    enabled: !!id,
  })

  const deleteMutation = useMutation({
    mutationFn: (scanId: string) => scansApi.delete(scanId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] })
      enqueueSnackbar('Scan deleted successfully', { variant: 'success' })
      navigate('/scans')
    },
    onError: (error: any) => {
      enqueueSnackbar(
        error?.response?.data?.detail || 'Failed to delete scan',
        { variant: 'error' }
      )
    },
  })

  const handleDelete = () => {
    if (scan?.status === 'running') {
      enqueueSnackbar('Cannot delete a scan that is currently running', { variant: 'warning' })
      return
    }
    if (window.confirm('Are you sure you want to delete this scan? This action cannot be undone.')) {
      deleteMutation.mutate(id!)
    }
  }

  if (scanLoading || resultsLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (!scan) {
    return <Typography>Scan not found</Typography>
  }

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

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
        <Button
          startIcon={<BackIcon />}
          onClick={() => navigate('/scans')}
        >
          Back to Scans
        </Button>
        <Button
          color="error"
          variant="outlined"
          startIcon={<DeleteIcon />}
          onClick={handleDelete}
          disabled={deleteMutation.isPending || scan?.status === 'running'}
        >
          Delete Scan
        </Button>
      </Box>

      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <Box>
              <Typography variant="h5" gutterBottom sx={{ fontWeight: 400 }}>
                Scan Details
              </Typography>
              <Box sx={{ display: 'flex', gap: 1, mt: 1 }}>
                <Chip label={scan.scan_type} />
                <Chip
                  label={scan.status}
                  color={
                    scan.status === 'completed'
                      ? 'success'
                      : scan.status === 'failed'
                      ? 'error'
                      : 'default'
                  }
                />
                {scan.scanner_version && (
                  <Chip label={`v${scan.scanner_version}`} variant="outlined" />
                )}
              </Box>
            </Box>
          </Box>
          {scan.error_message && (
            <Typography color="error" sx={{ mt: 2 }}>
              Error: {scan.error_message}
            </Typography>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardContent>
          <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
            Scan Results ({results?.length || 0})
          </Typography>
          {results && results.length === 0 ? (
            <Box sx={{ textAlign: 'center', py: 4 }}>
              <Typography variant="body1" color="text.secondary" gutterBottom>
                No scan results found
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                {scan.status === 'completed' 
                  ? 'The scan completed successfully but found no security issues. This could mean:' 
                  : 'The scan may still be running or encountered an issue.'}
              </Typography>
              {scan.status === 'completed' && (
                <Box component="ul" sx={{ textAlign: 'left', display: 'inline-block', mt: 2, mb: 0 }}>
                  <Typography component="li" variant="body2" color="text.secondary">
                    No code files were found at the source path
                  </Typography>
                  <Typography component="li" variant="body2" color="text.secondary">
                    The code is secure and passed all security checks
                  </Typography>
                  <Typography component="li" variant="body2" color="text.secondary">
                    The source path may not be configured correctly
                  </Typography>
                </Box>
              )}
              {scan.error_message && (
                <Typography variant="body2" color="error" sx={{ mt: 2 }}>
                  Error: {scan.error_message}
                </Typography>
              )}
            </Box>
          ) : (
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Rule ID</TableCell>
                    <TableCell>Rule Name</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>File</TableCell>
                    <TableCell>Line</TableCell>
                    <TableCell>Message</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {results?.map((result) => (
                    <TableRow key={result.id}>
                      <TableCell>
                        <Typography variant="body2" fontFamily="monospace">
                          {result.rule_id}
                        </Typography>
                      </TableCell>
                      <TableCell>{result.rule_name}</TableCell>
                      <TableCell>
                        <Chip
                          label={result.severity}
                          size="small"
                          color={getSeverityColor(result.severity) as any}
                        />
                      </TableCell>
                      <TableCell>{result.file_path || 'N/A'}</TableCell>
                      <TableCell>{result.line_number || 'N/A'}</TableCell>
                      <TableCell>{result.message}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          )}
        </CardContent>
      </Card>
    </Box>
  )
}

