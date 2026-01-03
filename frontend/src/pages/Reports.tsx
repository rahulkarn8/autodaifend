import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'react-router-dom'
import {
  Box,
  Typography,
  Card,
  CardContent,
  Button,
  CircularProgress,
  TextField,
  MenuItem,
  Grid,
  Divider,
  Chip,
} from '@mui/material'
import {
  Download as DownloadIcon,
  Assessment as ReportIcon,
  Description as DescriptionIcon,
  TableChart as TableChartIcon,
} from '@mui/icons-material'
import { reportsApi } from '../api/reports'
import { projectsApi } from '../api/projects'
import { useSnackbar } from 'notistack'
import { useState } from 'react'

export default function Reports() {
  const [searchParams] = useSearchParams()
  const projectId = searchParams.get('project_id')
  const { enqueueSnackbar } = useSnackbar()
  const [selectedProject, setSelectedProject] = useState<string | null>(projectId)

  const { data: projects } = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
  })

  const [downloading, setDownloading] = useState<string | null>(null)

  const handleDownloadReport = async (type: 'comprehensive' | 'heatmap') => {
    if (!selectedProject) {
      enqueueSnackbar('Please select a project', { variant: 'warning' })
      return
    }

    try {
      let blob: Blob
      let filename: string

      if (type === 'comprehensive') {
        blob = await reportsApi.generateComprehensive(selectedProject)
        filename = `report_${selectedProject}.pdf`
      } else {
        blob = await reportsApi.generateHeatmap(selectedProject)
        filename = `heatmap_${selectedProject}.png`
      }

      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)

      enqueueSnackbar('Report downloaded successfully', { variant: 'success' })
    } catch (error) {
      enqueueSnackbar('Failed to generate report', { variant: 'error' })
    }
  }

  const handleDownloadComplianceReport = async (
    standard: string,
    format: 'pdf' | 'xlsx' = 'pdf'
  ) => {
    if (!selectedProject) {
      enqueueSnackbar('Please select a project', { variant: 'warning' })
      return
    }

    setDownloading(`${standard}_${format}`)
    try {
      const blob = await reportsApi.generateComplianceReport(selectedProject, standard, format)
      const extension = format === 'pdf' ? 'pdf' : 'xlsx'
      const filename = `compliance_${standard}_${selectedProject}.${extension}`

      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)

      enqueueSnackbar('Compliance report downloaded successfully', { variant: 'success' })
    } catch (error) {
      enqueueSnackbar('Failed to generate compliance report', { variant: 'error' })
    } finally {
      setDownloading(null)
    }
  }

  const handleDownloadAllComplianceReports = async (format: 'pdf' | 'xlsx' = 'pdf') => {
    if (!selectedProject) {
      enqueueSnackbar('Please select a project', { variant: 'warning' })
      return
    }

    setDownloading(`all_${format}`)
    try {
      const blob = await reportsApi.generateAllComplianceReports(selectedProject, format)
      const extension = format === 'pdf' ? 'pdf' : 'xlsx'
      const filename = `compliance_all_standards_${selectedProject}.${extension}`

      const url = window.URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      window.URL.revokeObjectURL(url)
      document.body.removeChild(a)

      enqueueSnackbar('All compliance reports downloaded successfully', { variant: 'success' })
    } catch (error) {
      enqueueSnackbar('Failed to generate compliance reports', { variant: 'error' })
    } finally {
      setDownloading(null)
    }
  }

  const complianceStandards = [
    { value: 'iso_sae_21434', label: 'ISO/SAE 21434' },
    { value: 'unece_r155', label: 'UNECE R155' },
    { value: 'unece_r156', label: 'UNECE R156' },
    { value: 'autosar_security', label: 'AUTOSAR Security' },
    { value: 'nist_csf', label: 'NIST CSF' },
    { value: 'nist_800_53', label: 'NIST 800-53' },
  ]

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
          background: 'linear-gradient(135deg, #0EA5E9 0%, #8B5CF6 100%)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text',
          lineHeight: 1.4,
        }}
      >
        Reports
      </Typography>

      <Card>
        <CardContent>
          <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
            Generate Report
          </Typography>

          <TextField
            fullWidth
            select
            label="Select Project"
            value={selectedProject || ''}
            onChange={(e) => setSelectedProject(e.target.value)}
            margin="normal"
          >
            {projects?.map((project) => (
              <MenuItem key={project.id} value={project.id}>
                {project.name}
              </MenuItem>
            ))}
          </TextField>

          <Box sx={{ display: 'flex', gap: 2, mt: 3 }}>
            <Button
              variant="contained"
              startIcon={<ReportIcon />}
              onClick={() => handleDownloadReport('comprehensive')}
              disabled={!selectedProject}
            >
              Download Comprehensive Report (PDF)
            </Button>
            <Button
              variant="outlined"
              startIcon={<DownloadIcon />}
              onClick={() => handleDownloadReport('heatmap')}
              disabled={!selectedProject}
            >
              Download Risk Heatmap (PNG)
            </Button>
          </Box>
        </CardContent>
      </Card>

      <Card sx={{ mt: 3 }}>
        <CardContent>
          <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
            Compliance Reports with Scores
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
            Download detailed compliance reports for specific standards or all standards. Reports include compliance scores, status, and detailed findings.
          </Typography>

          <Box sx={{ mb: 3 }}>
            <Typography variant="subtitle2" sx={{ mb: 2, fontWeight: 400 }}>
              All Standards Report
            </Typography>
            <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>
              <Button
                variant="contained"
                startIcon={downloading === 'all_pdf' ? <CircularProgress size={16} /> : <DescriptionIcon />}
                onClick={() => handleDownloadAllComplianceReports('pdf')}
                disabled={!selectedProject || downloading !== null}
              >
                Download All Standards (PDF)
              </Button>
              <Button
                variant="outlined"
                startIcon={downloading === 'all_xlsx' ? <CircularProgress size={16} /> : <TableChartIcon />}
                onClick={() => handleDownloadAllComplianceReports('xlsx')}
                disabled={!selectedProject || downloading !== null}
              >
                Download All Standards (Excel)
              </Button>
            </Box>
          </Box>

          <Divider sx={{ my: 3 }} />

          <Typography variant="subtitle2" sx={{ mb: 2, fontWeight: 400 }}>
            Individual Standard Reports
          </Typography>
          <Grid container spacing={2}>
            {complianceStandards.map((standard) => (
              <Grid item xs={12} sm={6} md={4} key={standard.value}>
                <Card variant="outlined">
                  <CardContent>
                    <Typography variant="subtitle1" sx={{ mb: 2, fontWeight: 400 }}>
                      {standard.label}
                    </Typography>
                    <Box sx={{ display: 'flex', gap: 1, flexDirection: 'column' }}>
                      <Button
                        size="small"
                        variant="contained"
                        startIcon={downloading === `${standard.value}_pdf` ? <CircularProgress size={14} /> : <DescriptionIcon />}
                        onClick={() => handleDownloadComplianceReport(standard.value, 'pdf')}
                        disabled={!selectedProject || downloading !== null}
                        fullWidth
                      >
                        PDF
                      </Button>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={downloading === `${standard.value}_xlsx` ? <CircularProgress size={14} /> : <TableChartIcon />}
                        onClick={() => handleDownloadComplianceReport(standard.value, 'xlsx')}
                        disabled={!selectedProject || downloading !== null}
                        fullWidth
                      >
                        Excel
                      </Button>
                    </Box>
                  </CardContent>
                </Card>
              </Grid>
            ))}
          </Grid>
        </CardContent>
      </Card>
    </Box>
  )
}

