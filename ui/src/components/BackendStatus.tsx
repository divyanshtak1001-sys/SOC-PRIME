import { ShieldCheck, ShieldAlert } from 'lucide-react'
import { useApi } from '../lib/hooks'
import { api } from '../lib/api'
import type { HealthResponse } from '../lib/types'

// Global backend connectivity indicator — reflects the real GET /api/v1/health response.
export function BackendStatus() {
  const { data, error, loading, refresh } = useApi<HealthResponse>(() => api.health(), [], 15000)

  if (loading && !data && !error) {
    return (
      <div className="flex items-center gap-1.5 text-[11px] text-slate-500" role="status" aria-live="polite">
        <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-slate-600" />
        <span className="max-sm:hidden">Checking backend…</span>
      </div>
    )
  }

  if (error || !data) {
    return (
      <button
        onClick={() => void refresh()}
        title={error ?? 'Backend offline'}
        aria-label="Backend offline. Retry connection check."
        className="flex items-center gap-1.5 rounded border border-red-400/30 bg-red-400/10 px-2 py-1 text-[11px] text-red-300 max-sm:border-0 max-sm:bg-transparent max-sm:p-1"
      >
        <ShieldAlert size={13} />
        <span className="max-sm:hidden">Backend offline</span>
      </button>
    )
  }

  return (
    <button
      onClick={() => void refresh()}
      title={`SOC Prime backend v${data.version} — database: ${data.database}, WAL: ${data.wal_mode ? 'enabled' : 'disabled'}`}
      aria-label={`Backend online, version ${data.version}`}
      className="flex items-center gap-1.5 rounded border border-green-400/30 bg-green-400/10 px-2 py-1 text-[11px] text-green-300 max-sm:border-0 max-sm:bg-transparent max-sm:p-1"
    >
      <ShieldCheck size={13} />
      <span className="max-sm:hidden">Backend online · v{data.version} · WAL {data.wal_mode ? 'on' : 'off'}</span>
    </button>
  )
}
