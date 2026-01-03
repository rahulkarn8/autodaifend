/** Cybersecurity Plan Generator - Plan Detail Page. */
import React, { useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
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
  Tab,
  Tabs,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
  IconButton,
  Tooltip,
} from '@mui/material';
import {
  ArrowBack as ArrowBackIcon,
  Link as LinkIcon,
  Update as UpdateIcon,
} from '@mui/icons-material';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { plansApi } from '../api/plans';
import { scansApi } from '../api/scans';

interface TabPanelProps {
  children?: React.ReactNode;
  index: number;
  value: number;
}

function TabPanel(props: TabPanelProps) {
  const { children, value, index, ...other } = props;
  return (
    <div role="tabpanel" hidden={value !== index} {...other}>
      {value === index && <Box sx={{ p: 3 }}>{children}</Box>}
    </div>
  );
}

const PlanDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [tabValue, setTabValue] = useState(0);
  const [linkScanDialogOpen, setLinkScanDialogOpen] = useState(false);
  const [selectedWorkProduct, setSelectedWorkProduct] = useState<string>('');
  const [selectedScanId, setSelectedScanId] = useState<string>('');

  // Fetch plan details
  const { data: plan, isLoading } = useQuery({
    queryKey: ['plan', id],
    queryFn: () => plansApi.get(id!),
    enabled: !!id,
  });

  // Fetch activities
  const { data: activities = [] } = useQuery({
    queryKey: ['plan-activities', id],
    queryFn: () => plansApi.listActivities(id!),
    enabled: !!id,
  });

  // Fetch work products
  const { data: workProducts = [], isLoading: isLoadingWorkProducts } = useQuery({
    queryKey: ['plan-work-products', id],
    queryFn: () => plansApi.listWorkProducts(id!),
    enabled: !!id,
  });

  // Fetch responsibilities
  const { data: responsibilities = [] } = useQuery({
    queryKey: ['plan-responsibilities', id],
    queryFn: () => plansApi.listResponsibilities(id!),
    enabled: !!id,
  });

  // Get project_id from plan data
  // The plan summary doesn't include project_id, so we fetch from plans list
  const { data: plansList = [] } = useQuery({
    queryKey: ['plans'],
    queryFn: () => plansApi.list(),
    enabled: !!id,
  });
  
  const planData = plansList.find((p: any) => p.id === id);
  const projectId = planData?.project_id;

  // Fetch scans for linking (get from project)
  const { data: scans = [] } = useQuery({
    queryKey: ['scans', projectId],
    queryFn: () => scansApi.list(projectId),
    enabled: !!projectId,
  });

  // Link work product to scan mutation
  const linkScanMutation = useMutation({
    mutationFn: ({ wpId, scanId }: { wpId: string; scanId: string }) =>
      plansApi.linkWorkProductToScan(id!, wpId, scanId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['plan-work-products', id] });
      queryClient.invalidateQueries({ queryKey: ['plan', id] });
      setLinkScanDialogOpen(false);
      setSelectedWorkProduct('');
      setSelectedScanId('');
    },
    onError: (error: any) => {
      console.error('Failed to link work product to scan:', error);
      alert(error?.response?.data?.detail || 'Failed to link work product to scan');
    },
  });

  // Update progress mutation
  const updateProgressMutation = useMutation({
    mutationFn: () => plansApi.updateProgress(id!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['plan', id] });
    },
  });

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'completed':
      case 'approved':
        return 'success';
      case 'in_progress':
        return 'primary';
      case 'blocked':
      case 'rejected':
        return 'error';
      default:
        return 'default';
    }
  };

  const getRelevanceColor = (level: string) => {
    switch (level) {
      case 'critical':
        return 'error';
      case 'high':
        return 'warning';
      case 'medium':
        return 'info';
      default:
        return 'default';
    }
  };

  const handleLinkScan = () => {
    if (!selectedWorkProduct) {
      alert('Please select a work product');
      return;
    }
    if (!selectedScanId) {
      alert('Please select a scan');
      return;
    }
    if (!id) {
      alert('Plan ID is missing');
      return;
    }
    linkScanMutation.mutate({ wpId: selectedWorkProduct, scanId: selectedScanId });
  };

  if (isLoading || !plan) {
    return (
      <Box display="flex" justifyContent="center" alignItems="center" minHeight="400px">
        <CircularProgress />
      </Box>
    );
  }

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box display="flex" alignItems="center" mb={3}>
        <IconButton onClick={() => navigate('/plans')} sx={{ mr: 2 }}>
          <ArrowBackIcon />
        </IconButton>
        <Box flex={1}>
          <Typography variant="h4" component="h1" sx={{ fontWeight: 400, color: 'text.primary' }}>
            {plan.title}
          </Typography>
          <Typography variant="body2" color="text.secondary">
            {plan.created_by && `Created by ${plan.created_by} • `}
            {plan.created_at && new Date(plan.created_at).toLocaleDateString()}
          </Typography>
        </Box>
        <Button
          variant="outlined"
          startIcon={<UpdateIcon />}
          onClick={() => updateProgressMutation.mutate()}
          disabled={updateProgressMutation.isPending}
        >
          Update Progress
        </Button>
      </Box>

      {/* Plan Overview */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Progress
              </Typography>
              <LinearProgress
                variant="determinate"
                value={plan.progress_percentage}
                sx={{ height: 10, borderRadius: 5, mb: 1 }}
              />
              <Typography variant="h4">{plan.progress_percentage.toFixed(1)}%</Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Activities
              </Typography>
              <Typography variant="h4">
                {plan.activities.completed} / {plan.activities.total}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {plan.activities.in_progress} in progress
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Work Products
              </Typography>
              <Typography variant="h4">
                {plan.work_products.completed} / {plan.work_products.total}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {plan.work_products.in_progress} in progress
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Tabs */}
      <Card>
        <Tabs value={tabValue} onChange={(_e, newValue) => setTabValue(newValue)}>
          <Tab label="Activities" />
          <Tab label="Work Products" />
          <Tab label="Responsibilities" />
          <Tab label="Summary" />
        </Tabs>

        <TabPanel value={tabValue} index={0}>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Title</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Relevance</TableCell>
                <TableCell>Priority</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Assigned To</TableCell>
                <TableCell>Planned Dates</TableCell>
                <TableCell>Estimated Hours</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {activities.map((activity) => (
                <TableRow key={activity.id}>
                  <TableCell>
                    <Typography variant="body2" fontWeight="medium">
                      {activity.title}
                    </Typography>
                    {activity.description && (
                      <Typography variant="caption" color="text.secondary">
                        {activity.description}
                      </Typography>
                    )}
                  </TableCell>
                  <TableCell>
                    <Chip label={activity.activity_type || 'general'} size="small" />
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={activity.relevance_level}
                      color={getRelevanceColor(activity.relevance_level) as any}
                      size="small"
                    />
                  </TableCell>
                  <TableCell>
                    <Chip label={activity.priority || 'medium'} size="small" />
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={activity.status}
                      color={getStatusColor(activity.status) as any}
                      size="small"
                    />
                  </TableCell>
                  <TableCell>{activity.assigned_to || 'Unassigned'}</TableCell>
                  <TableCell>
                    {activity.planned_start_date && activity.planned_end_date ? (
                      <Typography variant="caption">
                        {new Date(activity.planned_start_date).toLocaleDateString()} -{' '}
                        {new Date(activity.planned_end_date).toLocaleDateString()}
                      </Typography>
                    ) : (
                      'Not scheduled'
                    )}
                  </TableCell>
                  <TableCell>{activity.estimated_hours || 0}h</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TabPanel>

        <TabPanel value={tabValue} index={1}>
          <Box display="flex" justifyContent="space-between" alignItems="center" mb={2}>
            {isLoadingWorkProducts ? (
              <Typography variant="body2" color="text.secondary">
                Loading work products...
              </Typography>
            ) : workProducts.length === 0 ? (
              <Typography variant="body2" color="text.secondary">
                No work products available. Work products are created automatically when activities are generated.
              </Typography>
            ) : (
              <Typography variant="body2" color="text.secondary">
                {workProducts.length} work product{workProducts.length !== 1 ? 's' : ''} available
              </Typography>
            )}
            <Button
              variant="outlined"
              startIcon={<LinkIcon />}
              onClick={() => {
                setLinkScanDialogOpen(true);
              }}
              disabled={workProducts.length === 0 || !projectId || isLoadingWorkProducts}
            >
              Link Work Product
            </Button>
          </Box>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Title</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Progress</TableCell>
                <TableCell>Assigned To</TableCell>
                <TableCell>Due Date</TableCell>
                <TableCell>Quality Score</TableCell>
                <TableCell>Actions</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {workProducts.map((wp) => (
                <TableRow key={wp.id}>
                  <TableCell>
                    <Typography variant="body2" fontWeight="medium">
                      {wp.title}
                    </Typography>
                  </TableCell>
                  <TableCell>
                    <Chip label={wp.work_product_type || 'general'} size="small" />
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={wp.status}
                      color={getStatusColor(wp.status) as any}
                      size="small"
                    />
                  </TableCell>
                  <TableCell>
                    <Box sx={{ minWidth: 100 }}>
                      <LinearProgress
                        variant="determinate"
                        value={wp.progress_percentage}
                        sx={{ height: 6, borderRadius: 3 }}
                      />
                      <Typography variant="caption">{wp.progress_percentage.toFixed(0)}%</Typography>
                    </Box>
                  </TableCell>
                  <TableCell>{wp.assigned_to || 'Unassigned'}</TableCell>
                  <TableCell>
                    {wp.due_date ? new Date(wp.due_date).toLocaleDateString() : 'No due date'}
                  </TableCell>
                  <TableCell>
                    {wp.quality_score !== undefined ? `${(wp.quality_score * 100).toFixed(0)}%` : 'N/A'}
                  </TableCell>
                  <TableCell>
                    <Tooltip title="Link to Scan">
                      <IconButton
                        size="small"
                        onClick={() => {
                          setSelectedWorkProduct(wp.id);
                          setSelectedScanId(''); // Reset scan selection
                          setLinkScanDialogOpen(true);
                        }}
                      >
                        <LinkIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TabPanel>

        <TabPanel value={tabValue} index={2}>
          <Table>
            <TableHead>
              <TableRow>
                <TableCell>Role</TableCell>
                <TableCell>Responsible Party</TableCell>
                <TableCell>Type</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Assigned Date</TableCell>
                <TableCell>Due Date</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {responsibilities.map((resp) => (
                <TableRow key={resp.id}>
                  <TableCell>{resp.role}</TableCell>
                  <TableCell>{resp.responsible_party}</TableCell>
                  <TableCell>
                    <Chip label={resp.responsibility_type} size="small" />
                  </TableCell>
                  <TableCell>
                    <Chip
                      label={resp.status}
                      color={getStatusColor(resp.status) as any}
                      size="small"
                    />
                  </TableCell>
                  <TableCell>
                    {resp.assigned_date ? new Date(resp.assigned_date).toLocaleDateString() : 'N/A'}
                  </TableCell>
                  <TableCell>
                    {resp.due_date ? new Date(resp.due_date).toLocaleDateString() : 'No due date'}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TabPanel>

        <TabPanel value={tabValue} index={3}>
          <Grid container spacing={2}>
            <Grid item xs={12} md={6}>
              <Card>
                <CardContent>
                  <Typography variant="h6" gutterBottom>
                    Activities by Relevance
                  </Typography>
                  <Box>
                    <Typography>Critical: {plan.activities.by_relevance.critical}</Typography>
                    <Typography>High: {plan.activities.by_relevance.high}</Typography>
                    <Typography>Medium: {plan.activities.by_relevance.medium}</Typography>
                    <Typography>Low: {plan.activities.by_relevance.low}</Typography>
                  </Box>
                </CardContent>
              </Card>
            </Grid>
            <Grid item xs={12} md={6}>
              <Card>
                <CardContent>
                  <Typography variant="h6" gutterBottom>
                    Work Products by Type
                  </Typography>
                  {Object.entries(plan.work_products.by_type).map(([type, count]) => (
                    <Typography key={type}>
                      {type}: {count}
                    </Typography>
                  ))}
                </CardContent>
              </Card>
            </Grid>
            {plan.critical_path && plan.critical_path.length > 0 && (
              <Grid item xs={12}>
                <Card>
                  <CardContent>
                    <Typography variant="h6" gutterBottom>
                      Critical Path
                    </Typography>
                    <Typography variant="body2" color="text.secondary">
                      {plan.critical_path.length} activities in critical path
                    </Typography>
                  </CardContent>
                </Card>
              </Grid>
            )}
          </Grid>
        </TabPanel>
      </Card>

      {/* Link Scan Dialog */}
      <Dialog open={linkScanDialogOpen} onClose={() => setLinkScanDialogOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Link Work Product to Scan</DialogTitle>
        <DialogContent>
          <Box sx={{ pt: 2 }}>
            <FormControl fullWidth sx={{ mb: 2 }}>
              <Select
                value={selectedWorkProduct}
                onChange={(e) => setSelectedWorkProduct(e.target.value)}
                displayEmpty
              >
                <MenuItem value="">Select Work Product</MenuItem>
                {workProducts.map((wp) => (
                  <MenuItem key={wp.id} value={wp.id}>
                    {wp.title}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
            <FormControl fullWidth>
              <Select
                value={selectedScanId}
                onChange={(e) => setSelectedScanId(e.target.value)}
                displayEmpty
                disabled={scans.length === 0}
              >
                <MenuItem value="">
                  {scans.length === 0 ? 'No scans available' : 'Select Scan'}
                </MenuItem>
                {scans.map((scan) => (
                  <MenuItem key={scan.id} value={scan.id}>
                    {scan.scan_type} - {new Date(scan.created_at).toLocaleDateString()}
                  </MenuItem>
                ))}
              </Select>
              {scans.length === 0 && projectId && (
                <Typography variant="caption" color="text.secondary" sx={{ mt: 1 }}>
                  No scans found for this project. Create a scan first.
                </Typography>
              )}
            </FormControl>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setLinkScanDialogOpen(false)}>Cancel</Button>
          <Button
            onClick={handleLinkScan}
            variant="contained"
            disabled={linkScanMutation.isPending || !selectedWorkProduct || !selectedScanId}
          >
            {linkScanMutation.isPending ? 'Linking...' : 'Link'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default PlanDetail;

