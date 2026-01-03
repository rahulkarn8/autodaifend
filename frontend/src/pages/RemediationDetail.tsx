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
  Divider,
  Alert,
  Paper,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
} from '@mui/material'
import {
  ArrowBack as BackIcon,
  ExpandMore as ExpandMoreIcon,
  Code as CodeIcon,
  CheckCircle as CheckIcon,
  Cancel as CancelIcon,
  Build as BuildIcon,
} from '@mui/icons-material'
import { remediationsApi } from '../api/remediations'
import { vulnerabilitiesApi } from '../api/vulnerabilities'
import { useSnackbar } from 'notistack'

export default function RemediationDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()

  const { data: remediation, isLoading, error } = useQuery({
    queryKey: ['remediation', id],
    queryFn: () => remediationsApi.get(id!),
    enabled: !!id,
  })

  const { data: vulnerability } = useQuery({
    queryKey: ['vulnerability', remediation?.vulnerability_id],
    queryFn: () => vulnerabilitiesApi.get(remediation!.vulnerability_id),
    enabled: !!remediation?.vulnerability_id,
  })

  const applyMutation = useMutation({
    mutationFn: () => remediationsApi.apply(id!, true),
    onSuccess: () => {
      enqueueSnackbar('Remediation applied successfully', { variant: 'success' })
      queryClient.invalidateQueries({ queryKey: ['remediation', id] })
    },
    onError: (error: any) => {
      const errorMessage = error?.response?.data?.detail || 'Failed to apply remediation'
      enqueueSnackbar(errorMessage, { variant: 'error' })
    },
  })

  const handleApply = () => {
    if (window.confirm('Are you sure you want to apply this remediation?')) {
      applyMutation.mutate()
    }
  }

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (error) {
    return (
      <Box sx={{ p: 4 }}>
        <Alert severity="error">
          Failed to load remediation: {error instanceof Error ? error.message : 'Unknown error'}
        </Alert>
        <Button startIcon={<BackIcon />} onClick={() => navigate('/remediations')} sx={{ mt: 2 }}>
          Back to Remediations
        </Button>
      </Box>
    )
  }

  if (!remediation) {
    return (
      <Box sx={{ p: 4 }}>
        <Alert severity="warning">Remediation not found</Alert>
        <Button startIcon={<BackIcon />} onClick={() => navigate('/remediations')} sx={{ mt: 2 }}>
          Back to Remediations
        </Button>
      </Box>
    )
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'verified':
        return 'success'
      case 'failed':
        return 'error'
      case 'applied':
        return 'info'
      case 'generated':
        return 'warning'
      default:
        return 'default'
    }
  }

  const getTypeColor = (type: string) => {
    switch (type) {
      case 'code_fix':
        return 'primary'
      case 'policy_hardening':
        return 'secondary'
      case 'ota_rollback':
        return 'warning'
      case 'isolation':
        return 'error'
      default:
        return 'default'
    }
  }

  return (
    <Box>
      <Button
        startIcon={<BackIcon />}
        onClick={() => navigate('/remediations')}
        sx={{ mb: 2 }}
      >
        Back to Remediations
      </Button>

      <Grid container spacing={3}>
        <Grid item xs={12}>
          <Card>
            <CardContent>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
                <Typography variant="h4" sx={{ fontWeight: 400, color: 'primary.main' }}>
                  Remediation Details
                </Typography>
                <Box sx={{ display: 'flex', gap: 1 }}>
                  <Chip
                    label={remediation.remediation_type}
                    color={getTypeColor(remediation.remediation_type)}
                    sx={{ textTransform: 'capitalize' }}
                  />
                  <Chip
                    label={remediation.status}
                    color={getStatusColor(remediation.status)}
                    sx={{ textTransform: 'capitalize' }}
                  />
                  {remediation.auto_generated && (
                    <Chip label="Auto Generated" size="small" color="info" />
                  )}
                </Box>
              </Box>

              <Divider sx={{ my: 2 }} />

              <Grid container spacing={2}>
                <Grid item xs={12} md={6}>
                  <Typography variant="body2" color="text.secondary">
                    Remediation ID
                  </Typography>
                  <Typography variant="body1" fontFamily="monospace" sx={{ mb: 2 }}>
                    {remediation.id}
                  </Typography>

                  <Typography variant="body2" color="text.secondary">
                    Created At
                  </Typography>
                  <Typography variant="body1" sx={{ mb: 2 }}>
                    {new Date(remediation.created_at).toLocaleString()}
                  </Typography>

                  {vulnerability && (
                    <>
                      <Typography variant="body2" color="text.secondary">
                        Related Vulnerability
                      </Typography>
                      <Button
                        size="small"
                        onClick={() => navigate(`/vulnerabilities/${remediation.vulnerability_id}`)}
                        sx={{ mb: 2 }}
                      >
                        {vulnerability.title || vulnerability.id}
                      </Button>
                    </>
                  )}
                </Grid>

                <Grid item xs={12} md={6}>
                  <Typography variant="body2" color="text.secondary">
                    Verification Status
                  </Typography>
                  <Box sx={{ mb: 2 }}>
                    {remediation.verification_passed !== undefined ? (
                      <Chip
                        icon={remediation.verification_passed ? <CheckIcon /> : <CancelIcon />}
                        label={remediation.verification_passed ? 'Passed' : 'Failed'}
                        color={remediation.verification_passed ? 'success' : 'error'}
                      />
                    ) : (
                      <Chip label="Not Verified" variant="outlined" />
                    )}
                  </Box>

                  {remediation.status === 'generated' && (
                    <Button
                      variant="contained"
                      startIcon={<BuildIcon />}
                      onClick={handleApply}
                      disabled={applyMutation.isPending}
                      sx={{ mb: 2 }}
                    >
                      {applyMutation.isPending ? 'Applying...' : 'Apply Remediation'}
                    </Button>
                  )}
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </Grid>

        {/* Code Changes */}
        {(remediation.code_diff || remediation.generated_code || remediation.original_code) && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'primary.main', mb: 2 }}>
                  <CodeIcon sx={{ mr: 1, verticalAlign: 'middle' }} />
                  Code Changes
                </Typography>

                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography>Code Diff</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    {remediation.code_diff ? (
                      <Paper
                        sx={{
                          p: 2,
                          bgcolor: 'grey.50',
                          color: '#000000',
                          fontFamily: 'monospace',
                          fontSize: '0.875rem',
                          overflow: 'auto',
                          maxHeight: 400,
                        }}
                      >
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>{remediation.code_diff}</pre>
                      </Paper>
                    ) : (
                      <Typography color="text.secondary">No diff available</Typography>
                    )}
                  </AccordionDetails>
                </Accordion>

                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography>Original Code</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    {remediation.original_code ? (
                      <Paper
                        sx={{
                          p: 2,
                          bgcolor: 'grey.50',
                          color: '#000000',
                          fontFamily: 'monospace',
                          fontSize: '0.875rem',
                          overflow: 'auto',
                          maxHeight: 400,
                        }}
                      >
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>{remediation.original_code}</pre>
                      </Paper>
                    ) : (
                      <Typography color="text.secondary">No original code available</Typography>
                    )}
                  </AccordionDetails>
                </Accordion>

                <Accordion>
                  <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                    <Typography>Generated Code</Typography>
                  </AccordionSummary>
                  <AccordionDetails>
                    {remediation.generated_code ? (
                      <Paper
                        sx={{
                          p: 2,
                          bgcolor: 'grey.50',
                          color: '#000000',
                          fontFamily: 'monospace',
                          fontSize: '0.875rem',
                          overflow: 'auto',
                          maxHeight: 400,
                        }}
                      >
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>{remediation.generated_code}</pre>
                      </Paper>
                    ) : (
                      <Typography color="text.secondary">No generated code available</Typography>
                    )}
                  </AccordionDetails>
                </Accordion>
              </CardContent>
            </Card>
          </Grid>
        )}

        {/* Policy & Configuration Changes */}
        {(remediation.policy_changes || remediation.configuration_changes) && (
          <Grid item xs={12} md={6}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'primary.main' }}>
                  Policy & Configuration
                </Typography>

                {remediation.policy_changes && (
                  <Box sx={{ mb: 2 }}>
                    <Typography variant="subtitle2" sx={{ color: '#000000', fontWeight: 500 }} gutterBottom>
                      Policy Changes
                    </Typography>
                    <Paper
                      sx={{
                        p: 2,
                        bgcolor: 'grey.50',
                        color: '#000000',
                        fontFamily: 'monospace',
                        fontSize: '0.875rem',
                        overflow: 'auto',
                        maxHeight: 200,
                      }}
                    >
                      <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>
                        {JSON.stringify(remediation.policy_changes, null, 2)}
                      </pre>
                    </Paper>
                  </Box>
                )}

                {remediation.configuration_changes && (
                  <Box>
                    <Typography variant="subtitle2" sx={{ color: '#000000', fontWeight: 500 }} gutterBottom>
                      Configuration Changes
                    </Typography>
                    <Paper
                      sx={{
                        p: 2,
                        bgcolor: 'grey.50',
                        color: '#000000',
                        fontFamily: 'monospace',
                        fontSize: '0.875rem',
                        overflow: 'auto',
                        maxHeight: 200,
                      }}
                    >
                      <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>
                        {JSON.stringify(remediation.configuration_changes, null, 2)}
                      </pre>
                    </Paper>
                  </Box>
                )}
              </CardContent>
            </Card>
          </Grid>
        )}

        {/* OTA & Isolation Strategies */}
        {(remediation.ota_strategy || remediation.isolation_strategy) && (
          <Grid item xs={12} md={6}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'primary.main' }}>
                  OTA & Isolation Strategies
                </Typography>

                {remediation.ota_strategy && (
                  <Box sx={{ mb: 2 }}>
                    <Typography variant="subtitle2" sx={{ color: '#000000', fontWeight: 500 }} gutterBottom>
                      OTA Strategy
                    </Typography>
                    <Paper
                      sx={{
                        p: 2,
                        bgcolor: 'grey.50',
                        color: '#000000',
                        fontFamily: 'monospace',
                        fontSize: '0.875rem',
                        overflow: 'auto',
                        maxHeight: 200,
                      }}
                    >
                      <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>
                        {JSON.stringify(remediation.ota_strategy, null, 2)}
                      </pre>
                    </Paper>
                  </Box>
                )}

                {remediation.isolation_strategy && (
                  <Box>
                    <Typography variant="subtitle2" sx={{ color: '#000000', fontWeight: 500 }} gutterBottom>
                      Isolation Strategy
                    </Typography>
                    <Paper
                      sx={{
                        p: 2,
                        bgcolor: 'grey.50',
                        color: '#000000',
                        fontFamily: 'monospace',
                        fontSize: '0.875rem',
                        overflow: 'auto',
                        maxHeight: 200,
                      }}
                    >
                      <pre style={{ margin: 0, whiteSpace: 'pre-wrap', color: '#000000' }}>
                        {JSON.stringify(remediation.isolation_strategy, null, 2)}
                      </pre>
                    </Paper>
                  </Box>
                )}
              </CardContent>
            </Card>
          </Grid>
        )}

        {/* Verification Notes */}
        {remediation.verification_passed !== undefined && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, color: 'primary.main' }}>
                  Verification Details
                </Typography>
                {remediation.verification_passed ? (
                  <Alert severity="success" sx={{ mb: 2 }}>
                    Verification Passed
                  </Alert>
                ) : (
                  <Alert severity="error" sx={{ mb: 2 }}>
                    Verification Failed
                  </Alert>
                )}
                {remediation.verification_notes && (
                  <Typography variant="body2" sx={{ fontFamily: 'monospace', whiteSpace: 'pre-wrap' }}>
                    {remediation.verification_notes}
                  </Typography>
                )}
              </CardContent>
            </Card>
          </Grid>
        )}
      </Grid>
    </Box>
  )
}

