import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuthStore } from './store/authStore'
import Layout from './components/Layout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Projects from './pages/Projects'
import ProjectDetail from './pages/ProjectDetail'
import Scans from './pages/Scans'
import ScanDetail from './pages/ScanDetail'
import Vulnerabilities from './pages/Vulnerabilities'
import VulnerabilityDetail from './pages/VulnerabilityDetail'
import Compliance from './pages/Compliance'
import Threats from './pages/Threats'
import ThreatDetail from './pages/ThreatDetail'
import Remediations from './pages/Remediations'
import RemediationDetail from './pages/RemediationDetail'
import Cases from './pages/Cases'
import CaseDetail from './pages/CaseDetail'
import Plans from './pages/Plans'
import PlanDetail from './pages/PlanDetail'
import QuantumCrypto from './pages/QuantumCrypto'
import QuantumCryptoList from './pages/QuantumCryptoList'
import Reports from './pages/Reports'
import AuditLogs from './pages/AuditLogs'
import Users from './pages/Users'
import Documents from './pages/Documents'

function PrivateRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated, token, user } = useAuthStore()
  
  // Check authentication status
  const isAuth = !!(token && user && isAuthenticated)
  
  if (!isAuth) {
    return <Navigate to="/login" replace />
  }
  
  return <>{children}</>
}

function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/"
        element={
          <PrivateRoute>
            <Layout />
          </PrivateRoute>
        }
      >
        <Route index element={<Dashboard />} />
        <Route path="projects" element={<Projects />} />
        <Route path="projects/:id" element={<ProjectDetail />} />
        <Route path="scans" element={<Scans />} />
        <Route path="scans/:id" element={<ScanDetail />} />
        <Route path="vulnerabilities" element={<Vulnerabilities />} />
        <Route path="vulnerabilities/:id" element={<VulnerabilityDetail />} />
        <Route path="compliance" element={<Compliance />} />
        <Route path="threats" element={<Threats />} />
        <Route path="threats/:id" element={<ThreatDetail />} />
        <Route path="remediations" element={<Remediations />} />
        <Route path="remediations/:id" element={<RemediationDetail />} />
        <Route path="cases" element={<Cases />} />
        <Route path="cases/:id" element={<CaseDetail />} />
        <Route path="plans" element={<Plans />} />
        <Route path="plans/:id" element={<PlanDetail />} />
        <Route path="quantum-crypto" element={<QuantumCryptoList />} />
        <Route path="quantum-crypto/:projectId" element={<QuantumCrypto />} />
        <Route path="reports" element={<Reports />} />
        <Route path="audit" element={<AuditLogs />} />
        <Route path="users" element={<Users />} />
        <Route path="documents" element={<Documents />} />
      </Route>
    </Routes>
  )
}

export default App

