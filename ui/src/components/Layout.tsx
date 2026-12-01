import { NavLink, Outlet } from 'react-router-dom'
import {
  Activity,
  BarChart3,
  FileText,
  FlaskConical,
  GitBranch,
  LayoutDashboard,
  BellRing,
  Radar,
  ScanSearch,
  Settings,
  Shield,
  Upload,
} from 'lucide-react'
import { BackendStatus } from './BackendStatus'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/monitoring', label: 'Live Monitoring', icon: Radar, end: false },
  { to: '/upload', label: 'Upload & Analyze', icon: Upload, end: false },
  { to: '/findings', label: 'Findings', icon: ScanSearch, end: false },
  { to: '/alerts', label: 'Alerts', icon: BellRing, end: false },
  { to: '/cases', label: 'Threat Cases', icon: Shield, end: false },
  { to: '/investigation', label: 'Investigation', icon: FlaskConical, end: false },
  { to: '/attack-graph', label: 'Attack Graph', icon: GitBranch, end: false },
  { to: '/analytics', label: 'Detection Analytics', icon: BarChart3, end: false },
  { to: '/reports', label: 'Reports', icon: FileText, end: false },
  { to: '/settings', label: 'Settings', icon: Settings, end: false },
]

export function Layout() {
  return (
    <div className="flex h-screen w-screen overflow-hidden">
      {/* Sidebar */}
      <aside className="flex w-[212px] shrink-0 flex-col border-r border-[#232836] bg-[#0e1116]">
        <div className="flex items-center gap-2.5 border-b border-[#232836] px-4 py-3.5">
          <div className="flex h-7 w-7 items-center justify-center rounded bg-[#7c6cf6]/15 ring-1 ring-[#7c6cf6]/40">
            <Activity size={15} className="text-[#9d8ffb]" />
          </div>
          <div>
            <div className="text-[13px] font-semibold tracking-wide text-slate-100">SOC PRIME</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">
              Security Operations
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-2 py-2">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `mb-0.5 flex items-center gap-2.5 rounded px-2.5 py-[7px] text-[12.5px] transition-colors ${
                  isActive
                    ? 'bg-[#7c6cf6]/12 font-medium text-[#b3a7ff] ring-1 ring-[#7c6cf6]/25'
                    : 'text-slate-400 hover:bg-[#171b24] hover:text-slate-200'
                }`
              }
            >
              <Icon size={15} strokeWidth={1.9} />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-[#232836] p-3">
          <BackendStatus />
        </div>
      </aside>

      {/* Main content */}
      <main className="flex min-w-0 flex-1 flex-col overflow-y-auto">
        <Outlet />
      </main>
    </div>
  )
}
