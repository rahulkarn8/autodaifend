import { useMemo } from 'react'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  Cell,
} from 'recharts'
import { Project } from '../api/projects'
import { Vulnerability } from '../api/vulnerabilities'

interface RiskHeatmapProps {
  projects: Project[]
  vulnerabilities: Vulnerability[]
}

export default function RiskHeatmap({ projects, vulnerabilities }: RiskHeatmapProps) {
  const data = useMemo(() => {
    return projects.map((project) => {
      const projectVulns = vulnerabilities.filter((v) => v.project_id === project.id)
      const critical = projectVulns.filter((v) => v.severity === 'critical').length
      const high = projectVulns.filter((v) => v.severity === 'high').length
      const medium = projectVulns.filter((v) => v.severity === 'medium').length
      const low = projectVulns.filter((v) => v.severity === 'low').length

      return {
        name: project.name.length > 15 ? project.name.substring(0, 15) + '...' : project.name,
        critical,
        high,
        medium,
        low,
        total: projectVulns.length,
      }
    })
  }, [projects, vulnerabilities])

  const colors = {
    critical: '#8B5CF6', // Purple (no red/orange)
    high: '#06B6D4', // Cyan (no red/orange)
    medium: '#3B82F6', // Blue (no red/orange)
    low: '#10B981', // Green (no red/orange)
  }

  return (
    <ResponsiveContainer width="100%" height={300}>
      <BarChart data={data}>
        <CartesianGrid strokeDasharray="3 3" stroke="rgba(74, 144, 226, 0.2)" />
        <Legend 
          wrapperStyle={{ color: '#E0E0E0', fontSize: '12px' }}
          verticalAlign="top"
          height={36}
          iconSize={12}
        />
        <XAxis 
          dataKey="name" 
          angle={-45} 
          textAnchor="end" 
          height={80}
          tick={{ fill: '#A0A0A0', fontSize: 10 }}
        />
        <YAxis tick={{ fill: '#A0A0A0' }} />
        <Tooltip 
          contentStyle={{ 
            backgroundColor: '#14192B', 
            border: '1px solid #4A90E2',
            borderRadius: '8px'
          }} 
        />
        <Bar dataKey="critical" stackId="a" fill={colors.critical}>
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={colors.critical} />
          ))}
        </Bar>
        <Bar dataKey="high" stackId="a" fill={colors.high}>
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={colors.high} />
          ))}
        </Bar>
        <Bar dataKey="medium" stackId="a" fill={colors.medium}>
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={colors.medium} />
          ))}
        </Bar>
        <Bar dataKey="low" stackId="a" fill={colors.low}>
          {data.map((entry, index) => (
            <Cell key={`cell-${index}`} fill={colors.low} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}

