/** Cybersecurity Plan Generator - Plans List Page. */
import React, { useState } from 'react';
import {
  Box,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  FormControl,
  Grid,
  LinearProgress,
  MenuItem,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  TextField,
  Typography,
  IconButton,
  Tooltip,
} from '@mui/material';
import {
  Add as AddIcon,
  Assignment as AssignmentIcon,
  CheckCircle as CheckCircleIcon,
  Schedule as ScheduleIcon,
  Visibility as VisibilityIcon,
  Edit as EditIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { useSnackbar } from 'notistack';
import { plansApi, Plan, PlanCreate } from '../api/plans';
import { projectsApi } from '../api/projects';

const Plans: React.FC = () => {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { enqueueSnackbar } = useSnackbar();
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [complianceDialogOpen, setComplianceDialogOpen] = useState(false);
  const [remediationDialogOpen, setRemediationDialogOpen] = useState(false);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [filterProjectId, setFilterProjectId] = useState<string>('');
  const [filterStatus, setFilterStatus] = useState<string>('');

  // Form state
  const [planForm, setPlanForm] = useState<PlanCreate>({
    project_id: '',
    title: '',
    description: '',
    plan_type: 'security_plan',
    target_standard: '',
    target_clause: '',
  });

  const [complianceForm, setComplianceForm] = useState({
    project_id: '',
    standard: 'ISO_SAE_21434',
    clause_id: '',
  });

  const [remediationForm, setRemediationForm] = useState({
    project_id: '',
    vulnerability_ids: [] as string[],
  });

  // Fetch projects
  const { data: projects = [] } = useQuery({
    queryKey: ['projects'],
    queryFn: projectsApi.list,
  });

  // Fetch plans
  const { data: plans = [], isLoading } = useQuery({
    queryKey: ['plans', filterProjectId, filterStatus],
    queryFn: () => plansApi.list(filterProjectId || undefined, filterStatus || undefined),
  });

  // Create plan mutation
  const createPlanMutation = useMutation({
    mutationFn: plansApi.create,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['plans'] });
      setCreateDialogOpen(false);
      setPlanForm({
        project_id: '',
        title: '',
        description: '',
        plan_type: 'security_plan',
        target_standard: '',
        target_clause: '',
      });
    },
  });

  // Generate compliance plan mutation
  const generateCompliancePlanMutation = useMutation({
    mutationFn: ({ projectId, standard, clauseId }: { projectId: string; standard: string; clauseId?: string }) =>
      plansApi.generateCompliancePlan(projectId, standard, clauseId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['plans'] });
      setComplianceDialogOpen(false);
      setComplianceForm({ project_id: '', standard: 'ISO_SAE_21434', clause_id: '' });
    },
  });

  // Generate remediation plan mutation
  const generateRemediationPlanMutation = useMutation({
    mutationFn: ({ projectId, vulnerabilityIds }: { projectId: string; vulnerabilityIds?: string[] }) =>
      plansApi.generateRemediationPlan(projectId, vulnerabilityIds),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['plans'] });
      setRemediationDialogOpen(false);
      setRemediationForm({ project_id: '', vulnerability_ids: [] });
      enqueueSnackbar('Remediation plan generated successfully', { variant: 'success' });
    },
    onError: (error: any) => {
      const errorMessage = error?.response?.data?.detail || error?.message || 'Failed to generate remediation plan';
      enqueueSnackbar(errorMessage, { variant: 'error' });
      console.error('Error generating remediation plan:', error);
    },
  });

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'active':
      case 'in_progress':
        return 'primary';
      case 'completed':
        return 'success';
      case 'draft':
        return 'default';
      case 'cancelled':
        return 'error';
      default:
        return 'default';
    }
  };

  const handleCreatePlan = () => {
    if (!planForm.project_id || !planForm.title) {
      alert('Please fill in required fields');
      return;
    }
    createPlanMutation.mutate(planForm);
  };

  const handleGenerateCompliancePlan = () => {
    if (!complianceForm.project_id || !complianceForm.standard) {
      alert('Please select project and standard');
      return;
    }
    generateCompliancePlanMutation.mutate({
      projectId: complianceForm.project_id,
      standard: complianceForm.standard,
      clauseId: complianceForm.clause_id || undefined,
    });
  };

  const handleGenerateRemediationPlan = () => {
    if (!remediationForm.project_id) {
      alert('Please select a project');
      return;
    }
    generateRemediationPlanMutation.mutate({
      projectId: remediationForm.project_id,
      vulnerabilityIds: remediationForm.vulnerability_ids.length > 0 ? remediationForm.vulnerability_ids : undefined,
    });
  };

  if (isLoading) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="400px">
        <CircularProgress />
      </Box>
    );
  }

  return (
    <Box sx={{ p: 3 }}>
      <Box display="flex" justifyContent="space-between" alignItems="center" mb={3}>
        <Typography variant="h4" component="h1" sx={{ fontWeight: 400, color: 'text.primary' }}>
          Cybersecurity Plans
        </Typography>
        <Box>
          <Button
            variant="outlined"
            startIcon={<AssignmentIcon />}
            onClick={() => setComplianceDialogOpen(true)}
            sx={{ mr: 1 }}
          >
            Compliance Plan
          </Button>
          <Button
            variant="outlined"
            startIcon={<ScheduleIcon />}
            onClick={() => setRemediationDialogOpen(true)}
            sx={{ mr: 1 }}
          >
            Remediation Plan
          </Button>
          <Button
            variant="contained"
            startIcon={<AddIcon />}
            onClick={() => setCreateDialogOpen(true)}
          >
            Create Plan
          </Button>
        </Box>
      </Box>

      {/* Filters */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Grid container spacing={2}>
            <Grid item xs={12} md={4}>
              <FormControl fullWidth>
                <Select
                  value={filterProjectId}
                  onChange={(e) => setFilterProjectId(e.target.value)}
                  displayEmpty
                >
                  <MenuItem value="">All Projects</MenuItem>
                  {projects.map((project) => (
                    <MenuItem key={project.id} value={project.id}>
                      {project.name}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} md={4}>
              <FormControl fullWidth>
                <Select
                  value={filterStatus}
                  onChange={(e) => setFilterStatus(e.target.value)}
                  displayEmpty
                >
                  <MenuItem value="">All Statuses</MenuItem>
                  <MenuItem value="draft">Draft</MenuItem>
                  <MenuItem value="active">Active</MenuItem>
                  <MenuItem value="in_progress">In Progress</MenuItem>
                  <MenuItem value="completed">Completed</MenuItem>
                  <MenuItem value="cancelled">Cancelled</MenuItem>
                </Select>
              </FormControl>
            </Grid>
          </Grid>
        </CardContent>
      </Card>

      {/* Plans Table */}
      <Card>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Title</TableCell>
              <TableCell>Project</TableCell>
              <TableCell>Type</TableCell>
              <TableCell>Status</TableCell>
              <TableCell>Progress</TableCell>
              <TableCell>Activities</TableCell>
              <TableCell>Work Products</TableCell>
              <TableCell>Created</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {plans.length === 0 ? (
              <TableRow>
                <TableCell colSpan={9} align="center">
                  <Typography variant="body2" color="text.secondary">
                    No plans found. Create a new plan to get started.
                  </Typography>
                </TableCell>
              </TableRow>
            ) : (
              plans.map((plan) => {
                const project = projects.find((p) => p.id === plan.project_id);
                return (
                  <TableRow key={plan.id} hover>
                    <TableCell>
                      <Typography variant="body2" fontWeight="medium">
                        {plan.title}
                      </Typography>
                    </TableCell>
                    <TableCell>{project?.name || 'Unknown'}</TableCell>
                    <TableCell>
                      <Chip label={plan.plan_type || 'security_plan'} size="small" />
                    </TableCell>
                    <TableCell>
                      <Chip
                        label={plan.status}
                        color={getStatusColor(plan.status) as any}
                        size="small"
                      />
                    </TableCell>
                    <TableCell>
                      <Box sx={{ minWidth: 100 }}>
                        <LinearProgress
                          variant="determinate"
                          value={plan.progress_percentage}
                          sx={{ height: 8, borderRadius: 4 }}
                        />
                        <Typography variant="caption" color="text.secondary">
                          {plan.progress_percentage.toFixed(1)}%
                        </Typography>
                      </Box>
                    </TableCell>
                    <TableCell>
                      {plan.completed_activities_count} / {plan.activities_count}
                    </TableCell>
                    <TableCell>
                      {plan.completed_work_products_count} / {plan.work_products_count}
                    </TableCell>
                    <TableCell>
                      {new Date(plan.created_at).toLocaleDateString()}
                    </TableCell>
                    <TableCell>
                      <Tooltip title="View Details">
                        <IconButton
                          size="small"
                          onClick={() => navigate(`/plans/${plan.id}`)}
                        >
                          <VisibilityIcon fontSize="small" />
                        </IconButton>
                      </Tooltip>
                    </TableCell>
                  </TableRow>
                );
              })
            )}
          </TableBody>
        </Table>
      </Card>

      {/* Create Plan Dialog */}
      <Dialog open={createDialogOpen} onClose={() => setCreateDialogOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle>Create Cybersecurity Plan</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 2 }}>
            <FormControl fullWidth sx={{ mb: 2 }}>
              <Select
                value={planForm.project_id}
                onChange={(e) => setPlanForm({ ...planForm, project_id: e.target.value })}
                displayEmpty
                required
              >
                <MenuItem value="">Select Project *</MenuItem>
                {projects.map((project) => (
                  <MenuItem key={project.id} value={project.id}>
                    {project.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <TextField
              fullWidth
              label="Title *"
              value={planForm.title}
              onChange={(e) => setPlanForm({ ...planForm, title: e.target.value })}
              sx={{ mb: 2 }}
              required
            />
            <TextField
              fullWidth
              label="Description"
              value={planForm.description}
              onChange={(e) => setPlanForm({ ...planForm, description: e.target.value })}
              multiline
              rows={3}
              sx={{ mb: 2 }}
            />
            <FormControl fullWidth sx={{ mb: 2 }}>
              <Select
                value={planForm.plan_type}
                onChange={(e) => setPlanForm({ ...planForm, plan_type: e.target.value })}
              >
                <MenuItem value="security_plan">Security Plan</MenuItem>
                <MenuItem value="compliance_plan">Compliance Plan</MenuItem>
                <MenuItem value="remediation_plan">Remediation Plan</MenuItem>
              </Select>
            </FormControl>
            <TextField
              fullWidth
              label="Target Standard (e.g., ISO_SAE_21434)"
              value={planForm.target_standard}
              onChange={(e) => setPlanForm({ ...planForm, target_standard: e.target.value })}
              sx={{ mb: 2 }}
            />
            <TextField
              fullWidth
              label="Target Clause (e.g., 8.4.1)"
              value={planForm.target_clause}
              onChange={(e) => setPlanForm({ ...planForm, target_clause: e.target.value })}
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCreateDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleCreatePlan}
            variant="contained"
            disabled={createPlanMutation.isPending}
          >
            {createPlanMutation.isPending ? 'Creating...' : 'Create'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Compliance Plan Dialog */}
      <Dialog open={complianceDialogOpen} onClose={() => setComplianceDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Generate Compliance Plan</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 2 }}>
            <FormControl fullWidth sx={{ mb: 2 }}>
              <Select
                value={complianceForm.project_id}
                onChange={(e) => setComplianceForm({ ...complianceForm, project_id: e.target.value })}
                displayEmpty
                required
              >
                <MenuItem value="">Select Project *</MenuItem>
                {projects.map((project) => (
                  <MenuItem key={project.id} value={project.id}>
                    {project.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <FormControl fullWidth sx={{ mb: 2 }}>
              <Select
                value={complianceForm.standard}
                onChange={(e) => setComplianceForm({ ...complianceForm, standard: e.target.value })}
                required
              >
                <MenuItem value="ISO_SAE_21434">ISO/SAE 21434</MenuItem>
                <MenuItem value="UNECE_R155">UNECE R155</MenuItem>
                <MenuItem value="UNECE_R156">UNECE R156</MenuItem>
              </Select>
            </FormControl>
            <TextField
              fullWidth
              label="Clause ID (optional)"
              value={complianceForm.clause_id}
              onChange={(e) => setComplianceForm({ ...complianceForm, clause_id: e.target.value })}
              placeholder="e.g., 8.4.1"
            />
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setComplianceDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleGenerateCompliancePlan}
            variant="contained"
            disabled={generateCompliancePlanMutation.isPending}
          >
            {generateCompliancePlanMutation.isPending ? 'Generating...' : 'Generate'}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Remediation Plan Dialog */}
      <Dialog open={remediationDialogOpen} onClose={() => setRemediationDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Generate Remediation Plan</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 2 }}>
            <FormControl fullWidth>
              <Select
                value={remediationForm.project_id}
                onChange={(e) => setRemediationForm({ ...remediationForm, project_id: e.target.value })}
                displayEmpty
                required
              >
                <MenuItem value="">Select Project *</MenuItem>
                {projects.map((project) => (
                  <MenuItem key={project.id} value={project.id}>
                    {project.name}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
              Leave vulnerability IDs empty to generate a plan for all vulnerabilities in the project.
            </Typography>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRemediationDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleGenerateRemediationPlan}
            variant="contained"
            disabled={generateRemediationPlanMutation.isPending}
          >
            {generateRemediationPlanMutation.isPending ? 'Generating...' : 'Generate'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default Plans;

