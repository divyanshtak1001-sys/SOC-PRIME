import { Navigate, Route, Routes } from 'react-router-dom'
import { Layout } from './components/Layout'
import Overview from './pages/Overview'
import LiveMonitoring from './pages/LiveMonitoring'
import UploadAnalyze from './pages/UploadAnalyze'
import Findings from './pages/Findings'
import Alerts from './pages/Alerts'
import ThreatCases from './pages/ThreatCases'
import Investigation from './pages/Investigation'
import AttackGraph from './pages/AttackGraph'
import DetectionAnalytics from './pages/DetectionAnalytics'
import Reports from './pages/Reports'
import Settings from './pages/Settings'

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="monitoring" element={<LiveMonitoring />} />
        <Route path="upload" element={<UploadAnalyze />} />
        <Route path="findings" element={<Findings />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="cases" element={<ThreatCases />} />
        <Route path="investigation" element={<Investigation />} />
        <Route path="attack-graph" element={<AttackGraph />} />
        <Route path="analytics" element={<DetectionAnalytics />} />
        <Route path="reports" element={<Reports />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
