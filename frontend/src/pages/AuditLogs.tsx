import { useQuery } from '@tanstack/react-query'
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
} from '@mui/material'
import { apiClient } from '../api/client'

export default function AuditLogs() {
  const { data: logs, isLoading } = useQuery({
    queryKey: ['audit-logs'],
    queryFn: async () => {
      const response = await apiClient.get('/audit')
      return response.data
    },
  })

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
          background: 'linear-gradient(135deg, #64748B 0%, #475569 100%)',
          WebkitBackgroundClip: 'text',
          WebkitTextFillColor: 'transparent',
          backgroundClip: 'text',
          lineHeight: 1.4,
        }}
      >
        Audit Logs
      </Typography>

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Event Type</TableCell>
              <TableCell>User</TableCell>
              <TableCell>Action</TableCell>
              <TableCell>Resource</TableCell>
              <TableCell>Timestamp</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {logs?.map((log: any) => (
              <TableRow key={log.id} hover>
                <TableCell>
                  <Chip label={log.event_type} size="small" />
                </TableCell>
                <TableCell>{log.username || 'N/A'}</TableCell>
                <TableCell>{log.action}</TableCell>
                <TableCell>
                  {log.resource_type && log.resource_id
                    ? `${log.resource_type}: ${log.resource_id.substring(0, 8)}...`
                    : 'N/A'}
                </TableCell>
                <TableCell>
                  {new Date(log.timestamp || log.created_at).toLocaleString()}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>
    </Box>
  )
}

