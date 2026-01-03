import { apiClient } from './client'

export interface CryptoFinding {
  id: string
  project_id: string
  file_path: string
  line_number: number
  library?: string
  algorithm: string
  key_size?: number
  curve?: string
  usage: string
  evidence?: string
  is_quantum_weak: boolean
  quantum_threat_scenario?: string
  risk_level?: string
  context?: string
  required_pqc_policy?: string
  current_policy?: string
  iso_21434_reference?: string
  created_at: string
}

export interface CryptoBOM {
  id: string
  project_id: string
  bom_version: string
  generated_at?: string
  scanner_version?: string
  bom_data: any
  total_findings: number
  quantum_weak_count: number
  hybrid_ready_count: number
  pqc_ready_count: number
  created_at: string
}

export interface ComplianceEvidence {
  project_id: string
  generated_at: string
  crypto_inventory: {
    total_findings: number
    quantum_weak: number
    by_context: Record<string, {
      total: number
      quantum_weak: number
      policy: string
    }>
    by_policy: Record<string, number>
  }
  migration_plan: {
    status: string
    findings_requiring_migration: Array<{
      finding_id: string
      file: string
      algorithm: string
      current_policy: string
      required_policy: string
      context: string
    }>
  }
  residual_risk: {
    level: string
    description: string
  }
  iso_21434_references: string[]
}

export interface Remediation {
  remediation_id: string
  description: string
  suggested_algorithm: string
  suggested_hybrid_approach: string
  code_diff?: string
  unit_tests?: string
  rollback_strategy?: string
}

export interface PQCPolicyMapping {
  context: string
  policy: string
  requirements?: any
  effective_date?: string
}

export const quantumCryptoApi = {
  runScan: async (projectId: string): Promise<{ scan_id: string; status: string; findings_count: number; quantum_weak_count: number; bom_id: string }> => {
    const response = await apiClient.post(`/quantum-crypto/scan/${projectId}`)
    return response.data
  },

  listFindings: async (projectId: string, quantumWeakOnly: boolean = false): Promise<CryptoFinding[]> => {
    try {
      const response = await apiClient.get<CryptoFinding[]>(`/quantum-crypto/findings/${projectId}`, {
        params: { quantum_weak_only: quantumWeakOnly },
      })
      return response.data || []
    } catch (error: any) {
      if (error.response?.status === 404) {
        return []
      }
      throw error
    }
  },
  
  getFindings: async (projectId: string, quantumWeakOnly: boolean = false): Promise<CryptoFinding[]> => {
    return quantumCryptoApi.listFindings(projectId, quantumWeakOnly)
  },

  getBOM: async (projectId: string): Promise<CryptoBOM | null> => {
    try {
      const response = await apiClient.get<CryptoBOM>(`/quantum-crypto/bom/${projectId}`)
      return response.data
    } catch (error: any) {
      if (error.response?.status === 404) {
        return null
      }
      throw error
    }
  },

  getComplianceEvidence: async (projectId: string): Promise<ComplianceEvidence> => {
    try {
      const response = await apiClient.get<ComplianceEvidence>(`/quantum-crypto/compliance-evidence/${projectId}`)
      return response.data
    } catch (error: any) {
      if (error.response?.status === 404) {
        // Return empty compliance evidence structure
        return {
          project_id: projectId,
          generated_at: new Date().toISOString(),
          crypto_inventory: {
            total_findings: 0,
            quantum_weak: 0,
            by_context: {},
            by_policy: {}
          },
          migration_plan: {
            status: "not_started",
            findings_requiring_migration: []
          },
          residual_risk: {
            level: "none",
            description: "No crypto findings to assess"
          },
          iso_21434_references: []
        }
      }
      throw error
    }
  },

  generateRemediation: async (findingId: string, remediationType?: string): Promise<Remediation> => {
    const params = remediationType ? { remediation_type: remediationType } : {}
    const response = await apiClient.post<Remediation>(`/quantum-crypto/remediation/${findingId}`, null, { params })
    return response.data
  },

  createPolicyMapping: async (projectId: string, mapping: PQCPolicyMapping): Promise<{ mapping_id: string; status: string }> => {
    const response = await apiClient.post(`/quantum-crypto/policy-mapping/${projectId}`, mapping)
    return response.data
  },
}

