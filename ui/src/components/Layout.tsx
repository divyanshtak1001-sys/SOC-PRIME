import { NavLink, Outlet } from 'react-router-dom'
import {
  Activity,
  Bell,
  ChartNoAxesCombined,
  FileText,
  LayoutDashboard,
  Microscope,
  ScanSearch,
  Settings,
  ShieldAlert,
  Upload,
  Workflow,
} from 'lucide-react'
import { BackendStatus } from './BackendStatus'
import { AssistantWidget } from './AssistantWidget'

const NAV = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/monitoring', label: 'Live Monitoring', icon: Activity, end: false },
  { to: '/upload', label: 'Upload & Analyze', icon: Upload, end: false },
  { to: '/findings', label: 'Findings', icon: ScanSearch, end: false },
  { to: '/alerts', label: 'Alerts', icon: Bell, end: false },
  { to: '/cases', label: 'Threat Cases', icon: ShieldAlert, end: false },
  { to: '/investigation', label: 'Investigation', icon: Microscope, end: false },
  { to: '/attack-graph', label: 'Attack Graph', icon: Workflow, end: false },
  { to: '/analytics', label: 'Detection Analytics', icon: ChartNoAxesCombined, end: false },
  { to: '/reports', label: 'Reports', icon: FileText, end: false },
  { to: '/settings', label: 'Settings', icon: Settings, end: false },
]

export function Layout() {
  return (
    <div className="flex h-dvh w-dvw overflow-hidden">
      {/* Sidebar */}
      <aside aria-label="Primary navigation" className="flex w-[212px] shrink-0 flex-col border-r border-soc-border bg-soc-bg max-sm:w-[58px]">
        <div className="flex items-center gap-2.5 border-b border-soc-border px-4 py-3.5 max-sm:justify-center max-sm:px-2">
          <div className="flex h-7 w-7 items-center justify-center rounded bg-[#7c6cf6]/15 ring-1 ring-[#7c6cf6]/40">
            <Activity size={15} className="text-[#9d8ffb]" />
          </div>
          <div className="max-sm:hidden">
            <div className="text-[13px] font-semibold tracking-wide text-slate-100">SOC PRIME</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">
              Security Operations
            </div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-2 py-2 max-sm:px-1">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={label}
              aria-label={label}
              className={({ isActive }) =>
                `mb-0.5 flex items-center gap-2.5 rounded px-2.5 py-[7px] text-[12.5px] transition-colors focus-visible:outline-offset-1 max-sm:justify-center max-sm:px-0 max-sm:py-2.5 ${isActive
                  ? 'bg-[#7c6cf6]/12 font-medium text-[#b3a7ff] ring-1 ring-[#7c6cf6]/25'
                  : 'text-slate-400 hover:bg-[#171b24] hover:text-slate-200'
                }`
              }
            >
              <Icon size={16} strokeWidth={1.8} aria-hidden="true" />
              <span className="max-sm:hidden">{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="border-t border-soc-border p-3 max-sm:flex max-sm:justify-center max-sm:p-2">
          <BackendStatus />
        </div>
      </aside>

      {/* Main content */}
      <main className="flex min-w-0 flex-1 flex-col overflow-y-auto">
        <Outlet />
      </main>
      <AssistantWidget />
    </div>
  )
}
