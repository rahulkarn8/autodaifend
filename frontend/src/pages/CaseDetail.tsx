import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useParams, useNavigate } from 'react-router-dom'
import { useState } from 'react'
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
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  MenuItem,
  FormControl,
  InputLabel,
  Select,
  Alert,
} from '@mui/material'
import {
  Download as DownloadIcon,
  Link as LinkIcon,
  People as PeopleIcon,
} from '@mui/icons-material'
import { casesApi, CaseStructure, WorkProductLink } from '../api/cases'
import { projectsApi } from '../api/projects'
import { scansApi, ScanResult } from '../api/scans'
import { vulnerabilitiesApi } from '../api/vulnerabilities'
import { remediationsApi } from '../api/remediations'
import { useSnackbar } from 'notistack'

interface ArgumentNode {
  argument_id: string
  argument_type: string
  claim?: string
  description?: string
  evidence_summary?: string
  reasoning?: string
  argument_strength?: string
  confidence_level?: string
  work_product_links?: Array<any>
  evidence_items?: Array<any>
  child_arguments?: ArgumentNode[]
}

export default function CaseDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { enqueueSnackbar } = useSnackbar()
  const queryClient = useQueryClient()
  const [tab, setTab] = useState(0)
  const [linkDialogOpen, setLinkDialogOpen] = useState(false)
  const [supplierDialogOpen, setSupplierDialogOpen] = useState(false)
  const [resultsDialogOpen, setResultsDialogOpen] = useState(false)
  const [selectedWorkProduct, setSelectedWorkProduct] = useState<{ type: string; id: string } | null>(null)
  const [linkFormData, setLinkFormData] = useState<WorkProductLink>({
    work_product_type: 'scan',
    work_product_id: '',
    link_type: 'supports',
    relevance: 'high',
  })
  const [supplierFormData, setSupplierFormData] = useState({
    supplier_id: '',
    supplier_name: '',
    evidence: [] as Array<any>,
  })

  const { data: caseData, isLoading } = useQuery({
    queryKey: ['case', id],
    queryFn: () => casesApi.get(id!),
    enabled: !!id,
    onSuccess: (data) => {
      // Debug: Log work products
      console.log('Case data loaded:', {
        work_products: data?.work_products,
        work_products_count: data?.work_products?.length || 0
      })
    },
  })

  // Get project ID from case data
  const projectId = caseData?.project_id || ''

  const { data: project } = useQuery({
    queryKey: ['project', projectId],
    queryFn: () => projectsApi.get(projectId),
    enabled: !!projectId,
  })

  const { data: scans } = useQuery({
    queryKey: ['scans', projectId],
    queryFn: () => scansApi.list(projectId),
    enabled: !!projectId,
  })

  const { data: vulnerabilities } = useQuery({
    queryKey: ['vulnerabilities', projectId],
    queryFn: () => vulnerabilitiesApi.list({ project_id: projectId }),
    enabled: !!projectId,
  })

  const { data: remediations } = useQuery({
    queryKey: ['remediations', projectId],
    queryFn: () => remediationsApi.list({ project_id: projectId }),
    enabled: !!projectId,
  })

  const linkWorkProductMutation = useMutation({
    mutationFn: (link: WorkProductLink) => casesApi.linkWorkProduct(id!, link),
    onSuccess: (data) => {
      setLinkDialogOpen(false)
      setLinkFormData({
        work_product_type: 'scan',
        work_product_id: '',
        link_type: 'supports',
        relevance: 'high',
      })
      enqueueSnackbar('Work product linked successfully', { variant: 'success' })
      // Update the case data immediately with the response
      if (data) {
        queryClient.setQueryData(['case', id], data)
      }
      // Also invalidate to ensure fresh data
      queryClient.invalidateQueries({ queryKey: ['case', id] })
    },
    onError: (error: any) => {
      enqueueSnackbar(error?.response?.data?.detail || 'Failed to link work product', { variant: 'error' })
      console.error('Error linking work product:', error)
    },
  })

  const addSupplierEvidenceMutation = useMutation({
    mutationFn: () =>
      casesApi.addSupplierEvidence(
        id!,
        supplierFormData.supplier_id,
        supplierFormData.supplier_name,
        supplierFormData.evidence
      ),
    onSuccess: () => {
      setSupplierDialogOpen(false)
      setSupplierFormData({
        supplier_id: '',
        supplier_name: '',
        evidence: [],
      })
      enqueueSnackbar('Supplier evidence added successfully', { variant: 'success' })
      queryClient.invalidateQueries({ queryKey: ['case', id] })
    },
    onError: (error: any) => {
      enqueueSnackbar(error?.response?.data?.detail || 'Failed to add supplier evidence', { variant: 'error' })
    },
  })

  const exportMutation = useMutation({
    mutationFn: (format: string) => casesApi.export(id!, format),
    onSuccess: (data, format) => {
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `case-${id}-${format}.json`
      a.click()
      URL.revokeObjectURL(url)
      enqueueSnackbar('Case exported successfully', { variant: 'success' })
    },
    onError: () => {
      enqueueSnackbar('Failed to export case', { variant: 'error' })
    },
  })

  const updateStatusMutation = useMutation({
    mutationFn: (status: string) => casesApi.updateStatus(id!, status),
    onSuccess: () => {
      enqueueSnackbar('Case status updated successfully', { variant: 'success' })
      queryClient.invalidateQueries({ queryKey: ['case', id] })
    },
    onError: () => {
      enqueueSnackbar('Failed to update case status', { variant: 'error' })
    },
  })

  const handleLinkWorkProduct = () => {
    if (!linkFormData.work_product_id) {
      enqueueSnackbar('Please select a work product', { variant: 'error' })
      return
    }
    linkWorkProductMutation.mutate(linkFormData)
  }

  const handleAddSupplierEvidence = () => {
    if (!supplierFormData.supplier_id || !supplierFormData.supplier_name || supplierFormData.evidence.length === 0) {
      enqueueSnackbar('Please fill in all required fields', { variant: 'error' })
      return
    }
    addSupplierEvidenceMutation.mutate()
  }

  const getWorkProductOptions = () => {
    const options: Array<{ type: string; id: string; label: string }> = []
    
    scans?.forEach((scan) => {
      options.push({ type: 'scan', id: scan.id, label: `Scan: ${scan.scan_type} (${scan.status})` })
    })
    
    vulnerabilities?.forEach((vuln) => {
      options.push({ type: 'vulnerability', id: vuln.id, label: `Vulnerability: ${vuln.title}` })
    })
    
    remediations?.forEach((rem) => {
      options.push({ type: 'remediation', id: rem.id, label: `Remediation: ${rem.remediation_type}` })
    })
    
    return options
  }

  const renderArgumentTree = (node: ArgumentNode, level: number = 0): React.ReactNode => {
    const indent = level * 2
    
    return (
      <Box key={node.argument_id} sx={{ ml: indent, mb: 2 }}>
        <Card variant="outlined">
          <CardContent>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', mb: 1 }}>
              <Box>
                <Typography variant="h6" sx={{ fontWeight: 400, mb: 1 }}>
                  {node.claim || node.argument_type}
                </Typography>
                {node.description && (
                  <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
                    {node.description}
                  </Typography>
                )}
                {node.evidence_summary && (
                  <Typography variant="body2" sx={{ mb: 1 }}>
                    <strong>Evidence:</strong> {node.evidence_summary}
                  </Typography>
                )}
                {node.reasoning && (
                  <Typography variant="body2" sx={{ mb: 1 }}>
                    <strong>Reasoning:</strong> {node.reasoning}
                  </Typography>
                )}
              </Box>
              <Box sx={{ display: 'flex', gap: 1 }}>
                {node.argument_strength && (
                  <Chip
                    label={`Strength: ${node.argument_strength}`}
                    size="small"
                    color={node.argument_strength === 'strong' ? 'success' : node.argument_strength === 'moderate' ? 'warning' : 'default'}
                  />
                )}
                {node.confidence_level && (
                  <Chip
                    label={`Confidence: ${node.confidence_level}`}
                    size="small"
                    variant="outlined"
                  />
                )}
              </Box>
            </Box>
            
            {node.work_product_links && node.work_product_links.length > 0 && (
              <Box sx={{ mt: 2 }}>
                <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 400 }}>
                  Work Products ({node.work_product_links.length}):
                </Typography>
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                  {node.work_product_links.map((link, idx) => (
                    <Chip
                      key={idx}
                      label={`${link.work_product_type}: ${link.work_product_id.substring(0, 8)}...`}
                      size="small"
                      variant="outlined"
                    />
                  ))}
                </Box>
              </Box>
            )}
          </CardContent>
        </Card>
        
        {node.child_arguments && node.child_arguments.length > 0 && (
          <Box sx={{ mt: 2 }}>
            {node.child_arguments.map((child) => renderArgumentTree(child, level + 1))}
          </Box>
        )}
      </Box>
    )
  }

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (!caseData) {
    return <Typography>Case not found</Typography>
  }

  const rootClaim = caseData.argumentation_tree?.root_claim

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" sx={{ fontWeight: 400, mb: 1, color: 'primary.main' }}>
            {caseData.case_title}
          </Typography>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Chip label={caseData.case_type || 'N/A'} />
            <Chip
              label={caseData.status}
              color={
                caseData.status === 'approved'
                  ? 'success'
                  : caseData.status === 'review'
                  ? 'warning'
                  : caseData.status === 'rejected'
                  ? 'error'
                  : 'default'
              }
            />
            {caseData.target_standard && <Chip label={caseData.target_standard} variant="outlined" />}
            {caseData.target_clause && <Chip label={`Clause: ${caseData.target_clause}`} size="small" />}
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 2 }}>
          <Button
            variant="outlined"
            startIcon={<LinkIcon />}
            onClick={() => setLinkDialogOpen(true)}
          >
            Link Work Product
          </Button>
          <Button
            variant="outlined"
            startIcon={<PeopleIcon />}
            onClick={() => setSupplierDialogOpen(true)}
          >
            Add Supplier Evidence
          </Button>
          <Button
            variant="contained"
            startIcon={<DownloadIcon />}
            onClick={() => exportMutation.mutate('json')}
          >
            Export
          </Button>
        </Box>
      </Box>

      {caseData.case_description && (
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="body1">{caseData.case_description}</Typography>
          </CardContent>
        </Card>
      )}

      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 400 }}>
                Arguments
              </Typography>
              <Typography variant="h4" sx={{ fontWeight: 400 }}>
                {caseData.argumentation_tree?.argument_count || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 400 }}>
                Evidence Items
              </Typography>
              <Typography variant="h4" sx={{ fontWeight: 400 }}>
                {caseData.argumentation_tree?.evidence_count || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 400 }}>
                Work Products
              </Typography>
              <Typography variant="h4" sx={{ fontWeight: 400 }}>
                {caseData.argumentation_tree?.work_product_count || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="subtitle2" sx={{ mb: 1, fontWeight: 400 }}>
                Suppliers
              </Typography>
              <Typography variant="h4" sx={{ fontWeight: 400 }}>
                {caseData.suppliers?.length || 0}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      <Tabs value={tab} onChange={(_, newValue) => setTab(newValue)} sx={{ mb: 3 }}>
        <Tab label="Argumentation Tree" />
        <Tab label="Work Products" />
        <Tab label="Suppliers" />
        <Tab label="Stitches" />
      </Tabs>

      {tab === 0 && (
        <Box>
          {rootClaim ? (
            <Box>
              {renderArgumentTree(rootClaim)}
            </Box>
          ) : (
            <Alert severity="info">No argumentation tree available. Start by adding evidence.</Alert>
          )}
        </Box>
      )}

      {tab === 1 && (
        <Box>
          {caseData?.work_products && Array.isArray(caseData.work_products) && caseData.work_products.length > 0 ? (
            <TableContainer component={Paper}>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Type</TableCell>
                    <TableCell>ID</TableCell>
                    <TableCell>Linked At</TableCell>
                    <TableCell align="right">Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {caseData.work_products.map((wp: any, idx: number) => {
                    const wpType = wp?.type || wp?.work_product_type || 'N/A'
                    const wpId = wp?.id || wp?.work_product_id || 'N/A'
                    return (
                      <TableRow key={idx}>
                        <TableCell>{wpType}</TableCell>
                        <TableCell>
                          <Typography variant="body2" fontFamily="monospace">
                            {wpId}
                          </Typography>
                        </TableCell>
                        <TableCell>{wp?.linked_at ? new Date(wp.linked_at).toLocaleString() : 'N/A'}</TableCell>
                        <TableCell align="right">
                          {wpType === 'scan' && (
                            <Button
                              size="small"
                              variant="outlined"
                              onClick={() => {
                                setSelectedWorkProduct({ type: wpType, id: wpId })
                                setResultsDialogOpen(true)
                              }}
                            >
                              View Results
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </TableContainer>
          ) : (
            <Alert severity="info">
              No work products linked yet. Use the "Link Work Product" button to add work products to this case.
              {caseData && (
                <Typography variant="body2" sx={{ mt: 1, fontStyle: 'italic' }}>
                  Debug: work_products = {JSON.stringify(caseData.work_products)}
                </Typography>
              )}
            </Alert>
          )}
        </Box>
      )}

      {tab === 2 && (
        <Box>
          {caseData.suppliers && caseData.suppliers.length > 0 ? (
            <Grid container spacing={2}>
              {caseData.suppliers.map((supplier, idx) => (
                <Grid item xs={12} md={6} key={idx}>
                  <Card>
                    <CardContent>
                      <Typography variant="h6" sx={{ fontWeight: 400, mb: 1 }}>
                        {supplier.supplier_name}
                      </Typography>
                      <Typography variant="body2" color="text.secondary">
                        ID: {supplier.supplier_id}
                      </Typography>
                      <Typography variant="body2" sx={{ mt: 1 }}>
                        Evidence Items: {supplier.evidence_count || 0}
                      </Typography>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          ) : (
            <Alert severity="info">No suppliers added yet.</Alert>
          )}
        </Box>
      )}

      {tab === 3 && (
        <Box>
          {caseData.stitches && caseData.stitches.length > 0 ? (
            <TableContainer component={Paper}>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Source Supplier</TableCell>
                    <TableCell>Target Supplier</TableCell>
                    <TableCell>Consistency</TableCell>
                    <TableCell>Gaps</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {caseData.stitches.map((stitch, idx) => (
                    <TableRow key={idx}>
                      <TableCell>{stitch.source_supplier}</TableCell>
                      <TableCell>{stitch.target_supplier}</TableCell>
                      <TableCell>
                        <Chip
                          label={stitch.consistency_check ? 'Consistent' : 'Inconsistent'}
                          size="small"
                          color={stitch.consistency_check ? 'success' : 'error'}
                        />
                      </TableCell>
                      <TableCell>{stitch.gaps_identified?.length || 0}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          ) : (
            <Alert severity="info">No stitches available. Add multiple suppliers to enable stitching.</Alert>
          )}
        </Box>
      )}

      {/* Link Work Product Dialog */}
      <Dialog open={linkDialogOpen} onClose={() => setLinkDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Link Work Product</DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 2 }}>
            <FormControl fullWidth>
              <InputLabel>Work Product Type</InputLabel>
              <Select
                value={linkFormData.work_product_type}
                onChange={(e) => setLinkFormData({ ...linkFormData, work_product_type: e.target.value })}
                label="Work Product Type"
              >
                <MenuItem value="scan">Scan</MenuItem>
                <MenuItem value="scan_result">Scan Result</MenuItem>
                <MenuItem value="vulnerability">Vulnerability</MenuItem>
                <MenuItem value="remediation">Remediation</MenuItem>
                <MenuItem value="compliance_check">Compliance Check</MenuItem>
                <MenuItem value="threat_analysis">Threat Analysis</MenuItem>
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <InputLabel>Work Product</InputLabel>
              <Select
                value={linkFormData.work_product_id}
                onChange={(e) => setLinkFormData({ ...linkFormData, work_product_id: e.target.value })}
                label="Work Product"
              >
                {getWorkProductOptions()
                  .filter((opt) => opt.type === linkFormData.work_product_type)
                  .map((opt) => (
                    <MenuItem key={opt.id} value={opt.id}>
                      {opt.label}
                    </MenuItem>
                  ))}
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <InputLabel>Link Type</InputLabel>
              <Select
                value={linkFormData.link_type}
                onChange={(e) => setLinkFormData({ ...linkFormData, link_type: e.target.value })}
                label="Link Type"
              >
                <MenuItem value="supports">Supports</MenuItem>
                <MenuItem value="contradicts">Contradicts</MenuItem>
                <MenuItem value="context">Context</MenuItem>
                <MenuItem value="reference">Reference</MenuItem>
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <InputLabel>Relevance</InputLabel>
              <Select
                value={linkFormData.relevance}
                onChange={(e) => setLinkFormData({ ...linkFormData, relevance: e.target.value })}
                label="Relevance"
              >
                <MenuItem value="high">High</MenuItem>
                <MenuItem value="medium">Medium</MenuItem>
                <MenuItem value="low">Low</MenuItem>
              </Select>
            </FormControl>
            <TextField
              label="Evidence Extract (Optional)"
              fullWidth
              multiline
              rows={3}
              value={linkFormData.evidence_extract || ''}
              onChange={(e) => setLinkFormData({ ...linkFormData, evidence_extract: e.target.value })}
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setLinkDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleLinkWorkProduct}
            variant="contained"
            disabled={linkWorkProductMutation.isPending}
          >
            {linkWorkProductMutation.isPending ? <CircularProgress size={20} /> : 'Link'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Scan Results Dialog */}
      <Dialog open={resultsDialogOpen} onClose={() => setResultsDialogOpen(false)} maxWidth="lg" fullWidth>
        <DialogTitle>
          Scan Results
          {selectedWorkProduct && (
            <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5, fontWeight: 400 }}>
              Work Product: {selectedWorkProduct.type} - {selectedWorkProduct.id.substring(0, 8)}...
            </Typography>
          )}
        </DialogTitle>
        <DialogContent>
          <WorkProductResults
            workProductType={selectedWorkProduct?.type || ''}
            workProductId={selectedWorkProduct?.id || ''}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setResultsDialogOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Add Supplier Evidence Dialog */}
      <Dialog open={supplierDialogOpen} onClose={() => setSupplierDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>Add Supplier Evidence</DialogTitle>
        <DialogContent>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mt: 2 }}>
            <TextField
              label="Supplier ID *"
              fullWidth
              value={supplierFormData.supplier_id}
              onChange={(e) => setSupplierFormData({ ...supplierFormData, supplier_id: e.target.value })}
            />
            <TextField
              label="Supplier Name *"
              fullWidth
              value={supplierFormData.supplier_name}
              onChange={(e) => setSupplierFormData({ ...supplierFormData, supplier_name: e.target.value })}
            />
            <Typography variant="subtitle2" sx={{ mt: 2, fontWeight: 400 }}>
              Evidence Items
            </Typography>
            <Alert severity="info">
              Select work products from the case to add as supplier evidence. This feature will be enhanced in future versions.
            </Alert>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSupplierDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleAddSupplierEvidence}
            variant="contained"
            disabled={addSupplierEvidenceMutation.isPending}
          >
            {addSupplierEvidenceMutation.isPending ? <CircularProgress size={20} /> : 'Add Evidence'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  )
}

// Component to display work product results
function WorkProductResults({ workProductType, workProductId }: { workProductType: string; workProductId: string }) {
  const { data: scanResults, isLoading } = useQuery({
    queryKey: ['scan-results', workProductId],
    queryFn: () => scansApi.getResults(workProductId),
    enabled: workProductType === 'scan' && !!workProductId,
  })

  const { data: scan } = useQuery({
    queryKey: ['scan', workProductId],
    queryFn: () => scansApi.get(workProductId),
    enabled: workProductType === 'scan' && !!workProductId,
  })

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (workProductType !== 'scan') {
    return (
      <Alert severity="info">
        Results viewing is currently only available for scan work products.
      </Alert>
    )
  }

  if (!scan) {
    return (
      <Alert severity="warning">
        Scan not found. The work product may have been deleted.
      </Alert>
    )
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
      <Box sx={{ mb: 2, display: 'flex', gap: 1, flexWrap: 'wrap' }}>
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

      <Typography variant="h6" gutterBottom sx={{ fontWeight: 400, mt: 2 }}>
        Scan Results ({scanResults?.length || 0})
      </Typography>

      {scanResults && scanResults.length === 0 ? (
        <Box sx={{ textAlign: 'center', py: 4 }}>
          <Typography variant="body1" color="text.secondary" gutterBottom>
            No scan results found
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
            {scan.status === 'completed'
              ? 'The scan completed successfully but found no security issues.'
              : 'The scan may still be running or encountered an issue.'}
          </Typography>
          {scan.error_message && (
            <Typography variant="body2" color="error" sx={{ mt: 2 }}>
              Error: {scan.error_message}
            </Typography>
          )}
        </Box>
      ) : (
        <TableContainer component={Paper} sx={{ mt: 2 }}>
          <Table size="small">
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
              {scanResults?.map((result: ScanResult) => (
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
                  <TableCell>
                    <Typography variant="body2" noWrap sx={{ maxWidth: 200 }}>
                      {result.file_path || 'N/A'}
                    </Typography>
                  </TableCell>
                  <TableCell>{result.line_number || 'N/A'}</TableCell>
                  <TableCell>
                    <Typography variant="body2" noWrap sx={{ maxWidth: 300 }}>
                      {result.message}
                    </Typography>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
    </Box>
  )
}

