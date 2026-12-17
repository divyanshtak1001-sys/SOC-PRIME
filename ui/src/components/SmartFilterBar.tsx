import { useEffect, useId, useRef, useState } from 'react'
import {
  Bookmark,
  ChevronDown,
  Clock,
  History,
  Search,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react'
import { api } from '../lib/api'
import type { FilterChip, SearchParseResponse, SearchSuggestionItem } from '../lib/types'

export interface SmartFilterValues {
  rawQuery: string
  search?: string
  host?: string
  host_contains?: string
  channel?: string
  channels?: string[]
  provider?: string
  event_id?: number
  event_ids?: number[]
  sid?: string
  user?: string
  process?: string
  ip?: string
  domain?: string
  file_hash?: string
  rule_id?: string
  mitre?: string
  case_id?: string
  alert_uid?: string
  report_id?: string
  verdict?: string
  severities?: string[]
  statuses?: string[]
  windowMinutes?: number
  start_time?: string
  end_time?: string
}

export interface FacetOption {
  value: string
  label: string
}

export interface SmartFilterBarProps {
  module: string
  placeholder?: string
  values: SmartFilterValues
  onChange: (next: SmartFilterValues) => void
  onClearAll?: () => void
  severityOptions?: FacetOption[]
  statusOptions?: FacetOption[]
  timePresets?: { label: string; minutes: number }[]
  showTimeControls?: boolean
  extraControls?: React.ReactNode
}

const DEFAULT_TIME_PRESETS = [
  { label: '15m', minutes: 15 },
  { label: '1h', minutes: 60 },
  { label: '6h', minutes: 360 },
  { label: '24h', minutes: 1440 },
  { label: '7d', minutes: 10080 },
]

const HISTORY_KEY_PREFIX = 'socprime.search.history.'
const HISTORY_ENABLED_KEY = 'socprime.search.history.enabled'
const VIEWS_KEY_PREFIX = 'socprime.search.views.'

interface SavedView {
  name: string
  values: SmartFilterValues
}

function loadHistoryEnabled(): boolean {
  try {
    return localStorage.getItem(HISTORY_ENABLED_KEY) !== 'false'
  } catch {
    return true
  }
}

function loadHistory(module: string): string[] {
  if (!loadHistoryEnabled()) return []
  try {
    const raw = localStorage.getItem(HISTORY_KEY_PREFIX + module)
    return raw ? (JSON.parse(raw) as string[]) : []
  } catch {
    return []
  }
}

function saveHistoryItem(module: string, query: string): string[] {
  const trimmed = query.trim()
  if (!trimmed || !loadHistoryEnabled()) return loadHistory(module)
  const existing = loadHistory(module).filter((item) => item !== trimmed)
  const updated = [trimmed, ...existing].slice(0, 8)
  try {
    localStorage.setItem(HISTORY_KEY_PREFIX + module, JSON.stringify(updated))
  } catch {
    /* ignore storage limits */
  }
  return updated
}

function loadSavedViews(module: string): SavedView[] {
  try {
    const raw = localStorage.getItem(VIEWS_KEY_PREFIX + module)
    return raw ? (JSON.parse(raw) as SavedView[]) : []
  } catch {
    return []
  }
}

function toDatetimeLocalValue(iso?: string): string {
  if (!iso) return ''
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${dt.getUTCFullYear()}-${pad(dt.getUTCMonth() + 1)}-${pad(dt.getUTCDate())}T${pad(dt.getUTCHours())}:${pad(dt.getUTCMinutes())}`
}

function fromDatetimeLocalUtc(val: string): string | undefined {
  if (!val) return undefined
  // Treat input as UTC consistently across the app
  const iso = val.length === 16 ? `${val}:00Z` : `${val}Z`
  const dt = new Date(iso)
  return Number.isNaN(dt.getTime()) ? undefined : dt.toISOString()
}

export function SmartFilterBar({
  module,
  placeholder = 'Search using plain language or identifiers (e.g. "failed logins last hour", EID 4688, IP, hash, T1059.001)…',
  values,
  onChange,
  onClearAll,
  severityOptions,
  statusOptions,
  timePresets = DEFAULT_TIME_PRESETS,
  showTimeControls = true,
  extraControls,
}: SmartFilterBarProps) {
  const inputId = useId()
  const [inputText, setInputText] = useState(values.rawQuery ?? '')
  const [dropdownOpen, setDropdownOpen] = useState(false)
  const [customRangeOpen, setCustomRangeOpen] = useState(Boolean(values.start_time || values.end_time))
  const [viewsOpen, setViewsOpen] = useState(false)
  const [suggestions, setSuggestions] = useState<SearchSuggestionItem[]>([])
  const [hints, setHints] = useState<string[]>([])
  const [activeIdx, setActiveIdx] = useState(-1)
  const [parseResult, setParseResult] = useState<SearchParseResponse | null>(null)
  const [history, setHistory] = useState<string[]>(() => loadHistory(module))
  const [historyEnabled, setHistoryEnabled] = useState<boolean>(loadHistoryEnabled)
  const [savedViews, setSavedViews] = useState<SavedView[]>(() => loadSavedViews(module))
  const [viewName, setViewName] = useState('')
  const containerRef = useRef<HTMLDivElement>(null)
  const suggestAbortRef = useRef<AbortController | null>(null)
  const parseAbortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    setInputText(values.rawQuery ?? '')
  }, [values.rawQuery])

  // Close dropdown on outside click
  useEffect(() => {
    const onDocClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setDropdownOpen(false)
        setViewsOpen(false)
      }
    }
    document.addEventListener('mousedown', onDocClick)
    return () => document.removeEventListener('mousedown', onDocClick)
  }, [])

  // Debounced suggestion fetch with AbortController cancellation
  useEffect(() => {
    if (!dropdownOpen) return
    const timer = window.setTimeout(() => {
      suggestAbortRef.current?.abort()
      const ctrl = new AbortController()
      suggestAbortRef.current = ctrl
      void api
        .searchSuggestions(module, inputText, ctrl.signal)
        .then((res) => {
          setSuggestions(res.suggestions)
          setHints(res.hints)
        })
        .catch(() => {
          /* ignore aborted/network errors during typing */
        })
    }, 180)
    return () => {
      window.clearTimeout(timer)
      suggestAbortRef.current?.abort()
    }
  }, [dropdownOpen, inputText, module])

  async function applyNaturalQuery(queryText: string) {
    const trimmed = queryText.trim()
    if (!trimmed) {
      setParseResult(null)
      onChange({
        windowMinutes: values.windowMinutes,
        rawQuery: '',
      })
      return
    }
    parseAbortRef.current?.abort()
    const ctrl = new AbortController()
    parseAbortRef.current = ctrl
    try {
      const parsed = await api.parseSearch(trimmed, module, ctrl.signal)
      setParseResult(parsed)
      const f = parsed.filters
      const next: SmartFilterValues = {
        rawQuery: trimmed,
        windowMinutes: values.windowMinutes,
        search: typeof f.search === 'string' ? f.search : undefined,
        host: typeof f.host === 'string' ? f.host : undefined,
        host_contains: typeof f.host_contains === 'string' ? f.host_contains : undefined,
        channel: typeof f.channel === 'string' ? f.channel : undefined,
        provider: typeof f.provider === 'string' ? f.provider : undefined,
        event_id: typeof f.event_id === 'number' ? f.event_id : undefined,
        event_ids: Array.isArray(f.event_ids) ? (f.event_ids as number[]) : undefined,
        sid: typeof f.sid === 'string' ? f.sid : undefined,
        user: typeof f.user === 'string' ? f.user : undefined,
        process: typeof f.process === 'string' ? f.process : undefined,
        ip: typeof f.ip === 'string' ? f.ip : undefined,
        domain: typeof f.domain === 'string' ? f.domain : undefined,
        file_hash: typeof f.file_hash === 'string' ? f.file_hash : undefined,
        rule_id: typeof f.rule_id === 'string' ? f.rule_id : undefined,
        mitre: typeof f.mitre === 'string' ? f.mitre : undefined,
        case_id: typeof f.case_id === 'string' ? f.case_id : undefined,
        alert_uid: typeof f.alert_uid === 'string' ? f.alert_uid : undefined,
        report_id: typeof f.report_id === 'string' ? f.report_id : undefined,
        severities: Array.isArray(f.severities) ? (f.severities as string[]) : values.severities,
        statuses: Array.isArray(f.statuses) ? (f.statuses as string[]) : values.statuses,
        start_time: typeof f.start_time === 'string' ? f.start_time : values.start_time,
        end_time: typeof f.end_time === 'string' ? f.end_time : values.end_time,
      }
      if (next.start_time || next.end_time) setCustomRangeOpen(true)
      setHistory(saveHistoryItem(module, trimmed))
      setDropdownOpen(false)
      onChange(next)
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return
      onChange({ ...values, rawQuery: trimmed, search: trimmed })
    }
  }

  // Build visible active chips from current values
  const activeChips: FilterChip[] = []
  if (values.host) activeChips.push({ key: 'host', label: 'Host', value: values.host, exact: true })
  if (values.host_contains) activeChips.push({ key: 'host_contains', label: 'Host contains', value: values.host_contains, exact: false })
  if (values.event_id != null) activeChips.push({ key: 'event_id', label: 'Event ID', value: String(values.event_id), exact: true })
  if (values.event_ids?.length) activeChips.push({ key: 'event_ids', label: 'Event IDs', value: values.event_ids.join(', '), exact: true })
  if (values.user) activeChips.push({ key: 'user', label: 'User', value: values.user, exact: true })
  if (values.sid) activeChips.push({ key: 'sid', label: 'SID', value: values.sid, exact: true })
  if (values.process) activeChips.push({ key: 'process', label: 'Process', value: values.process, exact: false })
  if (values.ip) activeChips.push({ key: 'ip', label: 'IP', value: values.ip, exact: true })
  if (values.domain) activeChips.push({ key: 'domain', label: 'Domain', value: values.domain, exact: true })
  if (values.file_hash) activeChips.push({ key: 'file_hash', label: 'Hash', value: values.file_hash.slice(0, 16) + '…', exact: true })
  if (values.channel) activeChips.push({ key: 'channel', label: 'Channel', value: values.channel, exact: true })
  if (values.provider) activeChips.push({ key: 'provider', label: 'Provider', value: values.provider, exact: false })
  if (values.rule_id) activeChips.push({ key: 'rule_id', label: 'Rule', value: values.rule_id, exact: true })
  if (values.mitre) activeChips.push({ key: 'mitre', label: 'ATT&CK', value: values.mitre, exact: true })
  if (values.case_id) activeChips.push({ key: 'case_id', label: 'Case', value: values.case_id, exact: true })
  if (values.alert_uid) activeChips.push({ key: 'alert_uid', label: 'Alert', value: values.alert_uid, exact: true })
  if (values.report_id) activeChips.push({ key: 'report_id', label: 'Report', value: values.report_id, exact: true })
  for (const sev of values.severities ?? []) {
    activeChips.push({ key: `severity:${sev}`, label: 'Severity', value: sev, exact: true })
  }
  for (const st of values.statuses ?? []) {
    activeChips.push({ key: `status:${st}`, label: 'Status', value: st, exact: true })
  }
  if (values.start_time || values.end_time) {
    activeChips.push({
      key: 'time_range',
      label: 'Range',
      value: `${values.start_time ? values.start_time.slice(0, 16).replace('T', ' ') : '…'} -> ${values.end_time ? values.end_time.slice(0, 16).replace('T', ' ') : 'now'} UTC`,
      exact: true,
    })
  }
  if (values.search) activeChips.push({ key: 'search', label: 'Search', value: values.search, exact: false })

  function removeChip(chipKey: string) {
    const next = { ...values }
    if (chipKey.startsWith('severity:')) {
      const target = chipKey.slice('severity:'.length)
      next.severities = (next.severities ?? []).filter((s) => s !== target)
      if (!next.severities.length) next.severities = undefined
    } else if (chipKey.startsWith('status:')) {
      const target = chipKey.slice('status:'.length)
      next.statuses = (next.statuses ?? []).filter((s) => s !== target)
      if (!next.statuses.length) next.statuses = undefined
    } else if (chipKey === 'time_range') {
      next.start_time = undefined
      next.end_time = undefined
      setCustomRangeOpen(false)
    } else {
      delete (next as Record<string, unknown>)[chipKey]
    }
    onChange(next)
  }

  function clearAll() {
    setInputText('')
    setParseResult(null)
    setCustomRangeOpen(false)
    if (onClearAll) {
      onClearAll()
    } else {
      onChange({ rawQuery: '', windowMinutes: values.windowMinutes ?? 60 })
    }
  }

  function toggleFacet(field: 'severities' | 'statuses', option: string) {
    const current = values[field] ?? []
    const nextList = current.includes(option)
      ? current.filter((item) => item !== option)
      : [...current, option]
    onChange({ ...values, [field]: nextList.length ? nextList : undefined })
  }

  function toggleHistoryPrivacy(enabled: boolean) {
    setHistoryEnabled(enabled)
    try {
      localStorage.setItem(HISTORY_ENABLED_KEY, String(enabled))
      if (!enabled) {
        localStorage.removeItem(HISTORY_KEY_PREFIX + module)
        setHistory([])
      }
    } catch {
      /* ignore */
    }
  }

  function clearHistory() {
    setHistory([])
    try {
      localStorage.removeItem(HISTORY_KEY_PREFIX + module)
    } catch {
      /* ignore */
    }
  }

  function saveCurrentView() {
    const name = viewName.trim()
    if (!name) return
    const updated = [{ name, values }, ...savedViews.filter((v) => v.name !== name)].slice(0, 8)
    setSavedViews(updated)
    setViewName('')
    try {
      localStorage.setItem(VIEWS_KEY_PREFIX + module, JSON.stringify(updated))
    } catch {
      /* ignore */
    }
  }

  function deleteView(name: string) {
    const updated = savedViews.filter((v) => v.name !== name)
    setSavedViews(updated)
    try {
      localStorage.setItem(VIEWS_KEY_PREFIX + module, JSON.stringify(updated))
    } catch {
      /* ignore */
    }
  }

  const navItems: { label: string; apply: () => void; kind: string }[] = [
    ...suggestions.slice(0, 8).map((s) => ({
      label: s.label,
      kind: s.category,
      apply: () => {
        const nextText = inputText.trim() ? `${inputText.trim()} ${s.insert_text}` : s.insert_text
        setInputText(nextText)
        void applyNaturalQuery(nextText)
      },
    })),
    ...hints.slice(0, 4).map((h) => ({
      label: h,
      kind: 'hint',
      apply: () => {
        setInputText(h)
        void applyNaturalQuery(h)
      },
    })),
  ]

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setDropdownOpen(true)
      setActiveIdx((i) => Math.min(navItems.length - 1, i + 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIdx((i) => Math.max(-1, i - 1))
    } else if (e.key === 'Escape') {
      setDropdownOpen(false)
      setActiveIdx(-1)
    } else if (e.key === 'Enter') {
      e.preventDefault()
      if (dropdownOpen && activeIdx >= 0 && navItems[activeIdx]) {
        navItems[activeIdx].apply()
        setActiveIdx(-1)
      } else {
        void applyNaturalQuery(inputText)
      }
    }
  }

  return (
    <div ref={containerRef} className="space-y-2 border-b border-[#232836] bg-[#10131a]/60 p-3">
      {/* Top search & quick action row */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[260px] flex-1">
          <label htmlFor={inputId} className="sr-only">
            Smart search for {module}
          </label>
          <Search size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            id={inputId}
            value={inputText}
            onFocus={() => setDropdownOpen(true)}
            onChange={(e) => {
              setInputText(e.target.value)
              setDropdownOpen(true)
              setActiveIdx(-1)
            }}
            onKeyDown={onKeyDown}
            placeholder={placeholder}
            aria-autocomplete="list"
            aria-expanded={dropdownOpen}
            className="w-full rounded border border-[#2a3040] bg-[#0d1015] py-1.5 pl-8 pr-20 text-[12px] text-slate-200 placeholder:text-slate-600 focus:border-[#7c6cf6] focus:outline-none"
          />
          <div className="absolute right-1.5 top-1/2 flex -translate-y-1/2 items-center gap-1">
            {inputText && (
              <button
                type="button"
                onClick={() => {
                  setInputText('')
                  void applyNaturalQuery('')
                }}
                aria-label="Clear search text"
                className="rounded p-1 text-slate-500 hover:text-slate-200"
              >
                <X size={12} />
              </button>
            )}
            <button
              type="button"
              onClick={() => void applyNaturalQuery(inputText)}
              className="inline-flex items-center gap-1 rounded bg-[#51469a] px-2 py-0.5 text-[10.5px] font-medium text-white hover:bg-[#6255b5]"
            >
              <Sparkles size={10} /> Apply
            </button>
          </div>

          {/* Autocomplete / hints / history dropdown */}
          {dropdownOpen && (
            <div className="absolute left-0 right-0 top-full z-40 mt-1 max-h-80 overflow-y-auto rounded-md border border-[#2f3649] bg-[#12151c] p-2 shadow-2xl">
              {suggestions.length > 0 && (
                <div className="mb-2">
                  <div className="px-1.5 pb-1 text-[9.5px] font-semibold uppercase tracking-wider text-slate-500">
                    Matching index values
                  </div>
                  {suggestions.slice(0, 8).map((s, idx) => (
                    <button
                      key={`${s.category}-${s.value}`}
                      type="button"
                      onClick={() => navItems[idx]?.apply()}
                      className={`flex w-full items-center justify-between rounded px-2 py-1 text-left text-[11.5px] ${
                        activeIdx === idx ? 'bg-[#7c6cf6]/20 text-white' : 'text-slate-300 hover:bg-[#1a1f2b]'
                      }`}
                    >
                      <span className="truncate">{s.label}</span>
                      <span className="ml-2 shrink-0 rounded border border-[#2a3040] px-1.5 py-0.5 font-mono text-[9.5px] text-[#aaa0fb]">
                        {s.insert_text}
                      </span>
                    </button>
                  ))}
                </div>
              )}

              {hints.length > 0 && (
                <div className="mb-2 border-t border-[#232836] pt-1.5">
                  <div className="px-1.5 pb-1 text-[9.5px] font-semibold uppercase tracking-wider text-slate-500">
                    Try natural-language queries
                  </div>
                  <div className="flex flex-wrap gap-1.5 px-1">
                    {hints.slice(0, 4).map((h, hIdx) => {
                      const idx = Math.min(suggestions.length, 8) + hIdx
                      return (
                        <button
                          key={h}
                          type="button"
                          onClick={() => navItems[idx]?.apply()}
                          className={`rounded border px-2 py-0.5 text-[10.5px] ${
                            activeIdx === idx
                              ? 'border-[#7c6cf6] bg-[#7c6cf6]/20 text-white'
                              : 'border-[#2a3040] bg-[#0f1218] text-slate-400 hover:border-[#51469a] hover:text-slate-200'
                          }`}
                        >
                          {h}
                        </button>
                      )
                    })}
                  </div>
                </div>
              )}

              <div className="border-t border-[#232836] pt-1.5">
                <div className="flex items-center justify-between px-1.5 pb-1 text-[9.5px] text-slate-500">
                  <span className="inline-flex items-center gap-1 font-semibold uppercase tracking-wider">
                    <History size={10} /> Recent searches
                  </span>
                  <div className="flex items-center gap-2">
                    <label className="flex cursor-pointer items-center gap-1 text-[10px]">
                      <input
                        type="checkbox"
                        checked={historyEnabled}
                        onChange={(e) => toggleHistoryPrivacy(e.target.checked)}
                      />
                      Save history
                    </label>
                    {history.length > 0 && (
                      <button type="button" onClick={clearHistory} className="text-[10px] text-slate-400 hover:text-red-300">
                        Clear
                      </button>
                    )}
                  </div>
                </div>
                {history.length > 0 ? (
                  <div className="flex flex-wrap gap-1 px-1">
                    {history.map((item) => (
                      <button
                        key={item}
                        type="button"
                        onClick={() => {
                          setInputText(item)
                          void applyNaturalQuery(item)
                        }}
                        className="rounded border border-[#232836] bg-[#0d1015] px-2 py-0.5 text-[10.5px] text-slate-400 hover:text-slate-200"
                      >
                        {item}
                      </button>
                    ))}
                  </div>
                ) : (
                  <div className="px-1.5 text-[10px] text-slate-600">
                    {historyEnabled ? 'No recent searches for this module.' : 'Search history disabled by privacy preference.'}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {/* Time presets */}
        {showTimeControls && (
          <div className="flex flex-wrap items-center gap-1">
            {timePresets.map((preset) => {
              const active = !values.start_time && !values.end_time && values.windowMinutes === preset.minutes
              return (
                <button
                  key={preset.minutes}
                  type="button"
                  onClick={() =>
                    onChange({
                      ...values,
                      windowMinutes: preset.minutes,
                      start_time: undefined,
                      end_time: undefined,
                    })
                  }
                  className={`rounded border px-2 py-1 text-[11px] transition-colors ${
                    active
                      ? 'border-[#7c6cf6] bg-[#7c6cf6]/15 font-medium text-[#c2b8ff]'
                      : 'border-[#2a3040] bg-[#0f1218] text-slate-400 hover:border-[#3d455c] hover:text-slate-200'
                  }`}
                >
                  {preset.label}
                </button>
              )
            })}
            <button
              type="button"
              onClick={() => setCustomRangeOpen((o) => !o)}
              className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] ${
                customRangeOpen || values.start_time || values.end_time
                  ? 'border-[#7c6cf6] bg-[#7c6cf6]/15 text-[#c2b8ff]'
                  : 'border-[#2a3040] bg-[#0f1218] text-slate-400 hover:text-slate-200'
              }`}
            >
              <Clock size={11} /> Range
            </button>
          </div>
        )}

        {/* Saved views menu */}
        <div className="relative">
          <button
            type="button"
            onClick={() => setViewsOpen((o) => !o)}
            className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-[11px] text-slate-300 hover:border-[#3d455c]"
          >
            <Bookmark size={11} /> Views <ChevronDown size={11} />
          </button>
          {viewsOpen && (
            <div className="absolute right-0 top-full z-40 mt-1 w-64 rounded-md border border-[#2f3649] bg-[#12151c] p-2.5 shadow-2xl">
              <div className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Save current filter view
              </div>
              <div className="flex gap-1">
                <input
                  value={viewName}
                  onChange={(e) => setViewName(e.target.value)}
                  placeholder="View name…"
                  className="min-w-0 flex-1 rounded border border-[#2a3040] bg-[#0d1015] px-2 py-1 text-[11px] text-slate-200"
                />
                <button
                  type="button"
                  onClick={saveCurrentView}
                  className="rounded bg-[#51469a] px-2 py-1 text-[10.5px] text-white"
                >
                  Save
                </button>
              </div>
              <div className="mt-2 border-t border-[#232836] pt-2">
                <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Saved views ({savedViews.length})
                </div>
                {savedViews.length === 0 ? (
                  <div className="text-[10.5px] text-slate-600">No saved views yet.</div>
                ) : (
                  <ul className="space-y-1">
                    {savedViews.map((v) => (
                      <li key={v.name} className="flex items-center justify-between gap-1 text-[11px]">
                        <button
                          type="button"
                          onClick={() => {
                            setInputText(v.values.rawQuery ?? '')
                            onChange(v.values)
                            setViewsOpen(false)
                          }}
                          className="truncate text-left text-slate-300 hover:text-[#aaa0fb]"
                        >
                          {v.name}
                        </button>
                        <button
                          type="button"
                          onClick={() => deleteView(v.name)}
                          aria-label={`Delete view ${v.name}`}
                          className="text-slate-600 hover:text-red-300"
                        >
                          <Trash2 size={11} />
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>

        {(activeChips.length > 0 || inputText) && (
          <button
            type="button"
            onClick={clearAll}
            className="inline-flex items-center gap-1 rounded border border-[#2a3040] bg-[#171b24] px-2 py-1 text-[11px] text-slate-300 hover:border-red-400/40 hover:text-red-200"
          >
            <X size={11} /> Clear all
          </button>
        )}
      </div>

      {/* Multi-select facet pills & extra controls */}
      {(severityOptions || statusOptions || extraControls) && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[11px]">
          {severityOptions && (
            <div className="flex flex-wrap items-center gap-1">
              <span className="mr-1 text-[10px] uppercase tracking-wider text-slate-500">Severity:</span>
              {severityOptions.map((opt) => {
                const active = (values.severities ?? []).includes(opt.value)
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => toggleFacet('severities', opt.value)}
                    className={`rounded border px-1.5 py-0.5 text-[10.5px] capitalize ${
                      active
                        ? 'border-[#7c6cf6] bg-[#7c6cf6]/20 text-[#d0c9ff]'
                        : 'border-[#252b39] bg-[#0f1218] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                )
              })}
            </div>
          )}
          {statusOptions && (
            <div className="flex flex-wrap items-center gap-1">
              <span className="mr-1 text-[10px] uppercase tracking-wider text-slate-500">Status:</span>
              {statusOptions.map((opt) => {
                const active = (values.statuses ?? []).includes(opt.value)
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => toggleFacet('statuses', opt.value)}
                    className={`rounded border px-1.5 py-0.5 text-[10.5px] capitalize ${
                      active
                        ? 'border-[#7c6cf6] bg-[#7c6cf6]/20 text-[#d0c9ff]'
                        : 'border-[#252b39] bg-[#0f1218] text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                )
              })}
            </div>
          )}
          {extraControls}
        </div>
      )}

      {/* Custom UTC Date Range */}
      {showTimeControls && customRangeOpen && (
        <div className="flex flex-wrap items-center gap-2 rounded border border-[#232836] bg-[#0d1015] px-2.5 py-2 text-[11px]">
          <span className="text-[10px] uppercase tracking-wider text-slate-500">Custom range (UTC):</span>
          <label className="flex items-center gap-1.5 text-slate-400">
            From
            <input
              type="datetime-local"
              value={toDatetimeLocalValue(values.start_time)}
              onChange={(e) => onChange({ ...values, start_time: fromDatetimeLocalUtc(e.target.value) })}
              className="rounded border border-[#2a3040] bg-[#12151c] px-2 py-0.5 text-[11px] text-slate-200"
            />
          </label>
          <label className="flex items-center gap-1.5 text-slate-400">
            To
            <input
              type="datetime-local"
              value={toDatetimeLocalValue(values.end_time)}
              onChange={(e) => onChange({ ...values, end_time: fromDatetimeLocalUtc(e.target.value) })}
              className="rounded border border-[#2a3040] bg-[#12151c] px-2 py-0.5 text-[11px] text-slate-200"
            />
          </label>
          {(values.start_time || values.end_time) && (
            <button
              type="button"
              onClick={() => {
                onChange({ ...values, start_time: undefined, end_time: undefined })
                setCustomRangeOpen(false)
              }}
              className="text-[10.5px] text-slate-400 hover:text-white"
            >
              Reset range
            </button>
          )}
        </div>
      )}

      {/* Active filter chips + parse notes/ambiguities */}
      {activeChips.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[10.5px]">
          <span className="text-slate-500">Active filters:</span>
          {activeChips.map((chip) => (
            <span
              key={chip.key}
              className="inline-flex items-center gap-1 rounded border border-[#3d366d] bg-[#1c1836] px-2 py-0.5 text-[#cbc3ff]"
            >
              <span className="text-slate-400">{chip.label}:</span>
              <span className="font-medium">{chip.value}</span>
              <button
                type="button"
                onClick={() => removeChip(chip.key)}
                aria-label={`Remove filter ${chip.label}`}
                className="ml-0.5 text-slate-400 hover:text-white"
              >
                <X size={10} />
              </button>
            </span>
          ))}
        </div>
      )}

      {parseResult && parseResult.notes.length > 0 && (
        <div className="text-[10.5px] text-slate-400">
          {parseResult.notes.join(' · ')}
        </div>
      )}
      {parseResult && parseResult.ambiguities.length > 0 && (
        <div className="rounded border border-amber-400/30 bg-amber-400/5 px-2.5 py-1.5 text-[11px] text-amber-200">
          {parseResult.ambiguities.join(' ')}
        </div>
      )}
    </div>
  )
}
