import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams, useNavigate } from 'react-router-dom'
import { useState } from 'react'
import {
  Box,
  Typography,
  Card,
  CardContent,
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
  Chip,
  Grid,
  Alert,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  MenuItem,
  Divider,
} from '@mui/material'
import {
  Security as SecurityIcon,
  Assessment as BOMIcon,
  Gavel as ComplianceIcon,
  Build as RemediationIcon,
  Science as QuantumIcon,
  Download as DownloadIcon,
} from '@mui/icons-material'
import { projectsApi } from '../api/projects'
import { quantumCryptoApi, CryptoFinding, CryptoBOM, ComplianceEvidence, Remediation } from '../api/quantumCrypto'
import { useSnackbar } from 'notistack'

export default function QuantumCrypto() {
  const { projectId } = useParams<{ projectId: string }>()
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [tab, setTab] = useState(0)
  const [remediationDialogOpen, setRemediationDialogOpen] = useState(false)
  const [selectedFinding, setSelectedFinding] = useState<CryptoFinding | null>(null)

  const { data: project } = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => projectsApi.get(projectId!),
    enabled: !!projectId,
  })

  const { data: findings, isLoading: findingsLoading } = useQuery({
    queryKey: ['quantum-crypto-findings', projectId],
    queryFn: () => quantumCryptoApi.listFindings(projectId!),
    enabled: !!projectId,
  })

  const { data: bom, isLoading: bomLoading } = useQuery({
    queryKey: ['quantum-crypto-bom', projectId],
    queryFn: () => quantumCryptoApi.getBOM(projectId!),
    enabled: !!projectId,
  })

  const { data: complianceEvidence, isLoading: complianceLoading } = useQuery({
    queryKey: ['quantum-crypto-compliance', projectId],
    queryFn: () => quantumCryptoApi.getComplianceEvidence(projectId!),
    enabled: !!projectId,
  })

  const scanMutation = useMutation({
    mutationFn: () => quantumCryptoApi.runScan(projectId!),
    onSuccess: (data) => {
      enqueueSnackbar(`Crypto inventory scan completed: ${data.findings_count} findings, ${data.quantum_weak_count} quantum-weak`, {
        variant: 'success',
      })
      queryClient.invalidateQueries({ queryKey: ['quantum-crypto-findings', projectId] })
      queryClient.invalidateQueries({ queryKey: ['quantum-crypto-bom', projectId] })
      queryClient.invalidateQueries({ queryKey: ['quantum-crypto-compliance', projectId] })
    },
    onError: (error: any) => {
      enqueueSnackbar(`Scan failed: ${error?.response?.data?.detail || 'Unknown error'}`, {
        variant: 'error',
      })
    },
  })

  const remediationMutation = useMutation({
    mutationFn: (findingId: string) => quantumCryptoApi.generateRemediation(findingId),
    onSuccess: (data) => {
      setSelectedFinding(null)
      setRemediationDialogOpen(true)
      enqueueSnackbar('Remediation generated successfully', { variant: 'success' })
    },
    onError: (error: any) => {
      enqueueSnackbar(`Failed to generate remediation: ${error?.response?.data?.detail || 'Unknown error'}`, {
        variant: 'error',
      })
    },
  })

  const handleRunScan = () => {
    scanMutation.mutate()
  }

  const handleGenerateRemediation = (finding: CryptoFinding) => {
    setSelectedFinding(finding)
    remediationMutation.mutate(finding.id)
  }

  const getRiskColor = (risk?: string) => {
    switch (risk) {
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

  const getPolicyColor = (policy?: string) => {
    switch (policy) {
      case 'hybrid':
        return 'success'
      case 'pqc':
        return 'info'
      default:
        return 'default'
    }
  }

  if (!projectId) {
    return (
      <Box>
        <Alert severity="info">Please select a project to view quantum crypto analysis</Alert>
      </Box>
    )
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" sx={{ fontWeight: 400, color: 'primary.main' }}>
            Quantum-Ready Crypto Suite
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {project?.name || 'Project'}
          </Typography>
        </Box>
        <Button
          variant="contained"
          startIcon={<QuantumIcon />}
          onClick={handleRunScan}
          disabled={scanMutation.isPending}
        >
          {scanMutation.isPending ? <CircularProgress size={20} /> : 'Run Crypto Inventory Scan'}
        </Button>
      </Box>

      <Tabs value={tab} onChange={(e, newValue) => setTab(newValue)} sx={{ mb: 3 }}>
        <Tab icon={<SecurityIcon />} label="Findings" />
        <Tab icon={<BOMIcon />} label="Crypto-BOM" />
        <Tab icon={<ComplianceIcon />} label="Compliance Evidence" />
      </Tabs>

      {tab === 0 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
              Cryptographic Findings
            </Typography>
            {findingsLoading ? (
              <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
                <CircularProgress />
              </Box>
            ) : findings && findings.length > 0 ? (
              <TableContainer>
                <Table>
                  <TableHead>
                    <TableRow>
                      <TableCell>File</TableCell>
                      <TableCell>Algorithm</TableCell>
                      <TableCell>Library</TableCell>
                      <TableCell>Usage</TableCell>
                      <TableCell>Quantum Weak</TableCell>
                      <TableCell>Risk</TableCell>
                      <TableCell>Policy</TableCell>
                      <TableCell align="right">Actions</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {findings.map((finding) => (
                      <TableRow key={finding.id} hover>
                        <TableCell>
                          <Typography variant="body2">{finding.file_path}</Typography>
                          <Typography variant="caption" color="text.secondary">
                            Line {finding.line_number}
                          </Typography>
                        </TableCell>
                        <TableCell>{finding.algorithm}</TableCell>
                        <TableCell>{finding.library || 'N/A'}</TableCell>
                        <TableCell>{finding.usage}</TableCell>
                        <TableCell>
                          <Chip
                            label={finding.is_quantum_weak ? 'Yes' : 'No'}
                            size="small"
                            color={finding.is_quantum_weak ? 'error' : 'success'}
                          />
                        </TableCell>
                        <TableCell>
                          {finding.risk_level && (
                            <Chip
                              label={finding.risk_level}
                              size="small"
                              color={getRiskColor(finding.risk_level) as any}
                            />
                          )}
                        </TableCell>
                        <TableCell>
                          {finding.required_pqc_policy && (
                            <Chip
                              label={finding.required_pqc_policy.toUpperCase()}
                              size="small"
                              color={getPolicyColor(finding.required_pqc_policy) as any}
                            />
                          )}
                        </TableCell>
                        <TableCell align="right">
                          {finding.is_quantum_weak && (
                            <Button
                              size="small"
                              variant="outlined"
                              onClick={() => handleGenerateRemediation(finding)}
                              disabled={remediationMutation.isPending}
                            >
                              Generate Remediation
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>
            ) : (
              <Alert severity="info">
                No cryptographic findings found. Run a crypto inventory scan to discover cryptographic usage.
              </Alert>
            )}
          </CardContent>
        </Card>
      )}

      {tab === 1 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
              Cryptographic Bill of Materials (Crypto-BOM)
            </Typography>
            {bomLoading ? (
              <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
                <CircularProgress />
              </Box>
            ) : bom ? (
              <Box>
                <Grid container spacing={2} sx={{ mb: 3 }}>
                  <Grid item xs={12} sm={6} md={3}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="h4" color="primary">
                          {bom.total_findings}
                        </Typography>
                        <Typography variant="body2" color="text.secondary">
                          Total Findings
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                  <Grid item xs={12} sm={6} md={3}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="h4" color="error">
                          {bom.quantum_weak_count}
                        </Typography>
                        <Typography variant="body2" color="text.secondary">
                          Quantum-Weak
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                  <Grid item xs={12} sm={6} md={3}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="h4" color="success.main">
                          {bom.hybrid_ready_count}
                        </Typography>
                        <Typography variant="body2" color="text.secondary">
                          Hybrid Ready
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                  <Grid item xs={12} sm={6} md={3}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="h4" color="info.main">
                          {bom.pqc_ready_count}
                        </Typography>
                        <Typography variant="body2" color="text.secondary">
                          PQC Ready
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                </Grid>

                <Button
                  variant="outlined"
                  startIcon={<DownloadIcon />}
                  onClick={() => {
                    const blob = new Blob([JSON.stringify(bom.bom_data, null, 2)], { type: 'application/json' })
                    const url = URL.createObjectURL(blob)
                    const a = document.createElement('a')
                    a.href = url
                    a.download = `crypto-bom-${project?.name || 'project'}.json`
                    a.click()
                    URL.revokeObjectURL(url)
                  }}
                >
                  Download Crypto-BOM JSON
                </Button>
              </Box>
            ) : (
              <Alert severity="info">
                No Crypto-BOM found. Run a crypto inventory scan to generate a Crypto-BOM.
              </Alert>
            )}
          </CardContent>
        </Card>
      )}

      {tab === 2 && (
        <Card>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2, fontWeight: 400 }}>
              Compliance Evidence
            </Typography>
            {complianceLoading ? (
              <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
                <CircularProgress />
              </Box>
            ) : complianceEvidence ? (
              <Box>
                <Grid container spacing={2} sx={{ mb: 3 }}>
                  <Grid item xs={12} md={6}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="subtitle1" sx={{ mb: 1, fontWeight: 400 }}>
                          Crypto Inventory Summary
                        </Typography>
                        <Typography variant="body2">
                          Total Findings: {complianceEvidence.crypto_inventory.total_findings}
                        </Typography>
                        <Typography variant="body2" color="error">
                          Quantum-Weak: {complianceEvidence.crypto_inventory.quantum_weak}
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                  <Grid item xs={12} md={6}>
                    <Card variant="outlined">
                      <CardContent>
                        <Typography variant="subtitle1" sx={{ mb: 1, fontWeight: 400 }}>
                          Residual Risk
                        </Typography>
                        <Chip
                          label={complianceEvidence.residual_risk.level.toUpperCase()}
                          color={complianceEvidence.residual_risk.level === 'high' ? 'error' : complianceEvidence.residual_risk.level === 'medium' ? 'warning' : 'success'}
                          sx={{ mb: 1 }}
                        />
                        <Typography variant="body2">
                          {complianceEvidence.residual_risk.description}
                        </Typography>
                      </CardContent>
                    </Card>
                  </Grid>
                </Grid>

                <Divider sx={{ my: 3 }} />

                <Typography variant="subtitle1" sx={{ mb: 2, fontWeight: 400 }}>
                  Migration Plan
                </Typography>
                {complianceEvidence.migration_plan.findings_requiring_migration.length > 0 ? (
                  <TableContainer>
                    <Table size="small">
                      <TableHead>
                        <TableRow>
                          <TableCell>File</TableCell>
                          <TableCell>Algorithm</TableCell>
                          <TableCell>Current Policy</TableCell>
                          <TableCell>Required Policy</TableCell>
                          <TableCell>Context</TableCell>
                        </TableRow>
                      </TableHead>
                      <TableBody>
                        {complianceEvidence.migration_plan.findings_requiring_migration.map((item, idx) => (
                          <TableRow key={idx}>
                            <TableCell>{item.file}</TableCell>
                            <TableCell>{item.algorithm}</TableCell>
                            <TableCell>{item.current_policy.toUpperCase()}</TableCell>
                            <TableCell>
                              <Chip
                                label={item.required_policy.toUpperCase()}
                                size="small"
                                color="success"
                              />
                            </TableCell>
                            <TableCell>{item.context}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  </TableContainer>
                ) : (
                  <Alert severity="success">No findings require migration. All policies are compliant.</Alert>
                )}

                <Divider sx={{ my: 3 }} />

                <Typography variant="subtitle1" sx={{ mb: 2, fontWeight: 400 }}>
                  ISO/SAE 21434 References
                </Typography>
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                  {complianceEvidence.iso_21434_references.map((ref, idx) => (
                    <Chip key={idx} label={ref} variant="outlined" />
                  ))}
                </Box>
              </Box>
            ) : (
              <Alert severity="info">
                No compliance evidence found. Run a crypto inventory scan to generate compliance evidence.
              </Alert>
            )}
          </CardContent>
        </Card>
      )}

      {/* Remediation Dialog */}
      <Dialog
        open={remediationDialogOpen}
        onClose={() => {
          setRemediationDialogOpen(false)
          setSelectedFinding(null)
        }}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>Remediation Suggestion</DialogTitle>
        <DialogContent>
          {remediationMutation.data && (
            <Box>
              <Typography variant="subtitle1" sx={{ mb: 1, fontWeight: 400 }}>
                Description
              </Typography>
              <Typography variant="body2" sx={{ mb: 2 }}>
                {remediationMutation.data.description}
              </Typography>

              <Typography variant="subtitle1" sx={{ mb: 1, mt: 2, fontWeight: 400 }}>
                Suggested Algorithm
              </Typography>
              <Typography variant="body2" sx={{ mb: 2 }}>
                {remediationMutation.data.suggested_algorithm}
              </Typography>

              <Typography variant="subtitle1" sx={{ mb: 1, mt: 2, fontWeight: 400 }}>
                Hybrid Approach
              </Typography>
              <Typography variant="body2" sx={{ mb: 2 }}>
                {remediationMutation.data.suggested_hybrid_approach}
              </Typography>

              {remediationMutation.data.code_diff && (
                <>
                  <Typography variant="subtitle1" sx={{ mb: 1, mt: 2, fontWeight: 400 }}>
                Code Diff
              </Typography>
                  <Box
                    component="pre"
                    sx={{
                      p: 2,
                      bgcolor: 'grey.100',
                      borderRadius: 1,
                      overflow: 'auto',
                      fontSize: '0.875rem',
                    }}
                  >
                    {remediationMutation.data.code_diff}
                  </Box>
                </>
              )}

              {remediationMutation.data.rollback_strategy && (
                <>
                  <Typography variant="subtitle1" sx={{ mb: 1, mt: 2, fontWeight: 400 }}>
                Rollback Strategy
              </Typography>
                  <Box
                    component="pre"
                    sx={{
                      p: 2,
                      bgcolor: 'grey.100',
                      borderRadius: 1,
                      overflow: 'auto',
                      fontSize: '0.875rem',
                      whiteSpace: 'pre-wrap',
                    }}
                  >
                    {remediationMutation.data.rollback_strategy}
                  </Box>
                </>
              )}
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => {
            setRemediationDialogOpen(false)
            setSelectedFinding(null)
          }}>
            Close
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

