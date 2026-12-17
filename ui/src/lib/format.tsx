import type { ReactElement } from 'react'

// Shared formatting helpers for the SOC Prime UI

export function fmtUtc(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return String(iso)
  return d.toISOString().replace('T', ' ').replace('Z', ' UTC')
}

export function fmtTimeShort(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return String(iso)
  return d.toISOString().slice(11, 19) + 'Z'
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  if (isNaN(d)) return String(iso)
  const diff = Date.now() - d
  const abs = Math.abs(diff)
  const s = Math.round(abs / 1000)
  if (s < 60) return diff >= 0 ? `${s}s ago` : `in ${s}s`
  const m = Math.round(s / 60)
  if (m < 60) return diff >= 0 ? `${m}m ago` : `in ${m}m`
  const h = Math.round(m / 60)
  if (h < 48) return diff >= 0 ? `${h}h ago` : `in ${h}h`
  const days = Math.round(h / 24)
  return diff >= 0 ? `${days}d ago` : `in ${days}d`
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  return `${(n / 1024 / 1024).toFixed(1)} MB`
}

export function fmtNum(n: number): string {
  return n.toLocaleString('en-US')
}

export function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n) + '…' : s
}

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const
export type Severity = (typeof SEVERITY_ORDER)[number]

export const SEVERITY_COLORS: Record<string, string> = {
  critical: 'text-red-400 bg-red-400/10 border-red-400/30',
  high: 'text-orange-400 bg-orange-400/10 border-orange-400/30',
  medium: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30',
  low: 'text-blue-400 bg-blue-400/10 border-blue-400/30',
  info: 'text-slate-400 bg-slate-400/10 border-slate-400/30',
}

export const STATUS_COLORS: Record<string, string> = {
  open: 'text-blue-300 bg-blue-400/10 border-blue-400/30',
  in_review: 'text-purple-300 bg-purple-400/10 border-purple-400/30',
  resolved: 'text-green-300 bg-green-400/10 border-green-400/30',
  escalated: 'text-red-300 bg-red-400/10 border-red-400/30',
  new: 'text-blue-300 bg-blue-400/10 border-blue-400/30',
  acknowledged: 'text-purple-300 bg-purple-400/10 border-purple-400/30',
  closed: 'text-green-300 bg-green-400/10 border-green-400/30',
}

export function Badge({ label, color }: { label: string; color?: string }): ReactElement {
  return (
    <span
      className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide ${color ?? 'text-slate-400 bg-slate-400/10 border-slate-400/30'}`}
    >
      {label}
    </span>
  )
}
