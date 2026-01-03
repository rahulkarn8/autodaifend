import { useQuery } from '@tanstack/react-query'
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
  List,
  ListItem,
  ListItemText,
} from '@mui/material'
import { ArrowBack as BackIcon } from '@mui/icons-material'
import { threatsApi } from '../api/threats'

export default function ThreatDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()

  const { data: threat, isLoading } = useQuery({
    queryKey: ['threat', id],
    queryFn: () => threatsApi.get(id!),
    enabled: !!id,
  })

  const { data: explanation } = useQuery({
    queryKey: ['threat-explanation', id],
    queryFn: () => threatsApi.explain(id!),
    enabled: !!id,
  })

  if (isLoading) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
        <CircularProgress />
      </Box>
    )
  }

  if (!threat) {
    return <Typography>Threat not found</Typography>
  }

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

  return (
    <Box>
      <Button
        startIcon={<BackIcon />}
        onClick={() => navigate('/threats')}
        sx={{ mb: 2 }}
      >
        Back to Threats
      </Button>

      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" sx={{ fontWeight: 400, mb: 1, color: 'primary.main' }}>
            {threat.title}
          </Typography>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Chip
              label={threat.threat_level}
              color={getThreatLevelColor(threat.threat_level) as any}
            />
            <Chip label={threat.status} variant="outlined" />
            {threat.risk_score && (
              <Chip label={`Risk: ${threat.risk_score.toFixed(2)}`} />
            )}
          </Box>
        </Box>
      </Box>

      <Grid container spacing={3}>
        <Grid item xs={12} md={8}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                Description
              </Typography>
              <Typography variant="body1" paragraph>
                {threat.description}
              </Typography>

              {threat.damage_scenario && (
                <>
                  <Divider sx={{ my: 2 }} />
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                    Damage Scenario
                  </Typography>
                  <Typography variant="body1" paragraph>
                    {threat.damage_scenario}
                  </Typography>
                </>
              )}

              {threat.attack_path && (
                <>
                  <Divider sx={{ my: 2 }} />
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                    Attack Path
                  </Typography>
                  <Typography variant="body1" paragraph>
                    {threat.attack_path}
                  </Typography>
                </>
              )}

              {threat.ai_explanation && (
                <>
                  <Divider sx={{ my: 2 }} />
                  <Alert severity="info">
                    <Typography variant="subtitle2" gutterBottom>
                      AI Explanation
                    </Typography>
                    <Typography variant="body2">
                      {threat.ai_explanation}
                    </Typography>
                  </Alert>
                </>
              )}

              {explanation && explanation.automotive_context && (
                <>
                  <Divider sx={{ my: 2 }} />
                  <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                    Automotive Context
                  </Typography>
                  <Typography variant="body1" paragraph>
                    {explanation.automotive_context}
                  </Typography>
                </>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                Details
              </Typography>
              <Box sx={{ mt: 2 }}>
                <Typography variant="body2" color="text.secondary">
                  Attack Vector
                </Typography>
                <Typography variant="body1" gutterBottom>
                  {threat.attack_vector || 'N/A'}
                </Typography>

                <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
                  Attacker Profile
                </Typography>
                <Typography variant="body1" gutterBottom>
                  {threat.attacker_profile || 'N/A'}
                </Typography>

                {threat.affected_components && threat.affected_components.length > 0 && (
                  <>
                    <Typography variant="body2" color="text.secondary" sx={{ mt: 2 }}>
                      Affected Components
                    </Typography>
                    <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5, mt: 1 }}>
                      {threat.affected_components.map((component, index) => (
                        <Chip key={index} label={component} size="small" />
                      ))}
                    </Box>
                  </>
                )}
              </Box>
            </CardContent>
          </Card>

          {threat.mitigation_strategies && threat.mitigation_strategies.length > 0 && (
            <Card sx={{ mt: 3 }}>
              <CardContent>
                <Typography variant="h6" gutterBottom sx={{ fontWeight: 400 }}>
                  Mitigation Strategies
                </Typography>
                <List dense>
                  {threat.mitigation_strategies.map((strategy, index) => (
                    <ListItem key={index}>
                      <ListItemText primary={strategy} />
                    </ListItem>
                  ))}
                </List>
              </CardContent>
            </Card>
          )}
        </Grid>
      </Grid>
    </Box>
  )
}

