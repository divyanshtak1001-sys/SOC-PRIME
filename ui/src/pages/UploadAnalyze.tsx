import { useMemo, useRef, useState } from 'react'
import {
  CheckCircle2,
  FileSpreadsheet,
  FileJson,
  FileWarning,
  File as FileIcon,
  Search,
  UploadCloud,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { Panel } from '../components/ui'
import { fmtBytes } from '../lib/format'

type UploadStatus = 'validating' | 'error'

const MAX_UPLOAD_BYTES = 50 * 1024 * 1024 // matches SOC_PRIME_MAX_UPLOAD_BYTES
const ACCEPTED_EXTENSIONS = ['.evtx', '.json', '.jsonl', '.csv'] as const

interface UploadedFile {
  file: File
  status: UploadStatus
  message?: string
  progress: number
  timezone?: string
  mapping?: CsvMapping
}

interface CsvMapping {
  timestampColumn: string
  hostColumn: string
  eventColumn: string
  channelColumn: string
  userColumn: string
  sidColumn: string
  dataColumn: string
}

const DEFAULT_CSV_MAPPING: CsvMapping = {
  timestampColumn: 'timestamp',
  hostColumn: 'host',
  eventColumn: 'event_id',
  channelColumn: 'channel',
  userColumn: 'user',
  sidColumn: 'sid',
  dataColumn: 'data',
}

const TIMEZONES = [
  'UTC',
  'Europe/Berlin',
  'Europe/London',
  'Europe/Paris',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Asia/Tokyo',
  'Asia/Kolkata',
  'Australia/Sydney',
]

// The UI intentionally validates uploads locally and does not forward telemetry with the
// collector credential. No authenticated analyst upload/parse API is currently exposed.
export default function UploadAnalyze() {
  const [items, setItems] = useState<UploadedFile[]>([])
  const [queueFilter, setQueueFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [dragging, setDragging] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)

  const filteredItems = useMemo(() => {
    const q = queueFilter.trim().toLowerCase()
    return items.filter((it) => {
      if (statusFilter && it.status !== statusFilter) return false
      if (q && !`${it.file.name} ${it.message ?? ''}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [items, queueFilter, statusFilter])

  function validate(file: File): UploadedFile {
    const ext = '.' + file.name.split('.').pop()?.toLowerCase()
    if (!(ACCEPTED_EXTENSIONS as readonly string[]).includes(ext)) {
      return {
        file,
        status: 'error',
        message: `Unsupported format ${ext}. Accepted: .evtx, .json/.jsonl, .csv`,
        progress: 0,
      }
    }
    if (file.size > MAX_UPLOAD_BYTES) {
      return {
        file,
        status: 'error',
        message: `File exceeds the 50 MB backend upload limit (${fmtBytes(file.size)})`,
        progress: 0,
      }
    }
    if (file.size === 0) {
      return { file, status: 'error', message: 'File is empty', progress: 0 }
    }
    return { file, status: 'validating', message: 'Local checks passed; file has not been uploaded or analyzed', progress: 100 }
  }

  function addFiles(files: FileList | null) {
    if (!files) return
    const validated = Array.from(files).map((file) => validate(file))
    setItems((prev) => [...prev, ...validated])
  }

  function updateItem(file: File, patch: Partial<UploadedFile>) {
    setItems((prev) => prev.map((it) => (it.file === file ? { ...it, ...patch } : it)))
  }

  return (
    <>
      <PageHeader
        title="Upload & Analyze"
        subtitle="Historical log analysis — EVTX, JSON/JSONL, CSV"
      />
      <PageBody>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
          {/* Dropzone */}
          <div className="xl:col-span-2">
            <Panel title="Upload files">
              <div
                onDragOver={(e) => {
                  e.preventDefault()
                  setDragging(true)
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={(e) => {
                  e.preventDefault()
                  setDragging(false)
                  addFiles(e.dataTransfer.files)
                }}
                onClick={() => inputRef.current?.click()}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-md border-2 border-dashed px-8 py-12 text-center transition-colors ${dragging
                    ? 'border-[#7c6cf6]/70 bg-[#7c6cf6]/5'
                    : 'border-[#2a3040] bg-[#0f1218] hover:border-[#3a415a]'
                  }`}
              >
                <UploadCloud size={32} className={dragging ? 'text-[#9d8ffb]' : 'text-slate-600'} />
                <div className="mt-3 text-[13.5px] font-medium text-slate-200">
                  Drag & drop log files here
                </div>
                <div className="mt-1 text-[12px] text-slate-500">
                  or click to browse — .evtx, .json / .jsonl, .csv — up to 50 MB per file
                </div>
                <input
                  ref={inputRef}
                  type="file"
                  multiple
                  accept=".evtx,.json,.jsonl,.csv"
                  className="hidden"
                  onChange={(e) => addFiles(e.target.files)}
                />
              </div>

              <div className="mt-3 grid grid-cols-3 gap-2 text-[11px]">
                <FormatCard icon={<FileIcon size={14} />} name=".evtx" desc="Accepted locally; backend parsing is not available from this UI" />
                <FormatCard icon={<FileJson size={14} />} name=".json / .jsonl" desc="Accepted locally; backend parsing is not available from this UI" />
                <FormatCard icon={<FileSpreadsheet size={14} />} name=".csv" desc="Accepted locally; mapping is a draft and not submitted" />
              </div>

              <p className="mt-3 rounded border border-amber-400/20 bg-amber-400/5 p-2.5 text-[11.5px] leading-relaxed text-amber-200/80">
                <strong>Not yet analyzed:</strong> files are validated locally (format, size, emptiness)
                and queued only in this browser session. Server-side parsing is not available from this UI;
                no data has been uploaded, parsed, or stored. Collector credentials are never exposed to
                the browser. Use the backend's supported authorized ingest workflow instead.
              </p>
            </Panel>

            {/* File queue */}
            <Panel
              title={`Upload queue (${filteredItems.length}/${items.length})`}
              className="mt-3"
              dense
              actions={
                <div className="flex items-center gap-1.5">
                  <div className="relative">
                    <Search size={11} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                      aria-label="Filter uploaded files"
                      value={queueFilter}
                      onChange={(e) => setQueueFilter(e.target.value)}
                      placeholder="Filter files or results…"
                      className="rounded border border-[#2a3040] bg-[#0f1218] py-0.5 pl-6 pr-2 text-[11px] text-slate-200"
                    />
                  </div>
                  <select
                    aria-label="Filter upload status"
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    className="rounded border border-[#2a3040] bg-[#0f1218] px-1.5 py-0.5 text-[11px] text-slate-300"
                  >
                    <option value="">All statuses</option>
                    <option value="validating">Valid</option>
                    <option value="error">Errors</option>
                  </select>
                </div>
              }
            >
              {filteredItems.length === 0 ? (
                <div className="px-3 py-8 text-center text-[12px] text-slate-500">
                  {items.length === 0 ? 'No files uploaded yet.' : 'No matching files found for these filters.'}
                </div>
              ) : (
                <ul className="divide-y divide-[#232836]">
                  {filteredItems.map((it, i) => (
                    <li key={i} className="px-3 py-2.5">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2.5">
                          {it.status === 'error' ? (
                            <FileWarning size={15} className="text-red-400" />
                          ) : (
                            <CheckCircle2 size={15} className="text-green-400" />
                          )}
                          <div>
                            <div className="text-[12.5px] font-medium text-slate-200">
                              {it.file.name}
                            </div>
                            <div className="text-[11px] text-slate-500">
                              {fmtBytes(it.file.size)}
                              {it.message && ` · ${it.message}`}
                            </div>
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          {it.file.name.toLowerCase().endsWith('.csv') && it.status !== 'error' && (
                            <button
                              onClick={() =>
                                updateItem(it.file, { mapping: { ...DEFAULT_CSV_MAPPING } })
                              }
                              className="rounded border border-[#2a3040] bg-[#171b24] px-2 py-0.5 text-[11px] text-slate-300 hover:border-[#3a415a]"
                            >
                              Column mapping
                            </button>
                          )}
                          <button
                            onClick={() => setItems((prev) => prev.filter((x) => x.file !== it.file))}
                            className="text-[11px] text-slate-500 hover:text-red-300"
                          >
                            Remove
                          </button>
                        </div>
                      </div>
                      <div className="mt-1.5 h-1 overflow-hidden rounded bg-[#1c212c]">
                        <div
                          className={`h-full ${it.status === 'error' ? 'bg-red-400' : 'bg-[#7c6cf6]'}`}
                          style={{ width: `${it.status === 'validating' ? 100 : it.progress}%` }}
                        />
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          {/* Analysis panel */}
          <div className="space-y-3">
            <Panel title="Analysis status">
              <div className="space-y-2 text-[12px] text-slate-400">
                <Row label="Client validation" value="Implemented" ok />
                <Row label="Server-side parse (EVTX/JSON/CSV)" value="Unavailable from this UI; files remain local" />
                <Row label="Normalization & dedup" value="Implemented for authorized live collector ingest" ok />
                <Row label="Detection & correlation" value="Not run — awaiting authorized backend upload" />
                <Row label="Results summary" value="No analysis results" />
              </div>
            </Panel>

            <Panel title="Timezone selection (CSV / naive timestamps)">
              <label className="block text-[11px] uppercase tracking-wider text-slate-500">
                Assume timezone for timestamps without offset
              </label>
              <select
                defaultValue="UTC"
                onChange={(e) => {
                  const tz = e.target.value
                  setItems((prev) => prev.map((it) => ({ ...it, timezone: tz })))
                }}
                className="mt-1.5 w-full rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1.5 text-[12px] text-slate-200 focus:border-[#7c6cf6]/60 focus:outline-none"
              >
                {TIMEZONES.map((tz) => (
                  <option key={tz}>{tz}</option>
                ))}
              </select>
              <p className="mt-2 text-[11px] text-slate-500">
                This is a local draft preference only; it is not currently applied to server-side parsing.
              </p>
            </Panel>

            <Panel title="CSV column mapping">
              <p className="mb-2 text-[11.5px] text-slate-400">
                Map your CSV headers to the normalized event schema. Defaults shown match the
                documented CSV schema; adjust to your file before ingestion.
              </p>
              <div className="space-y-1.5">
                {Object.entries(DEFAULT_CSV_MAPPING).map(([field, placeholder]) => (
                  <label key={field} className="flex items-center justify-between gap-2 text-[11.5px]">
                    <span className="text-slate-500">{field.replace('Column', '')}</span>
                    <input
                      placeholder={placeholder}
                      onChange={() =>
                        setItems((prev) =>
                          prev.map((it) => ({
                            ...it,
                            mapping: { ...DEFAULT_CSV_MAPPING, ...it.mapping },
                          })),
                        )
                      }
                      className="w-40 rounded border border-[#2a3040] bg-[#0f1218] px-2 py-1 text-right text-[11.5px] text-slate-200 placeholder:text-slate-600 focus:border-[#7c6cf6]/60 focus:outline-none"
                    />
                  </label>
                ))}
              </div>
              <p className="mt-2.5 text-[11px] text-slate-500">
                Mapping is retained on this queued item only. No upload request is sent.
              </p>
            </Panel>
          </div>
        </div>

        <Panel title="Results summary" className="mt-3" dense>
          <div className="px-3 py-8 text-center text-[12px] text-slate-500">
            No server analysis results. The queue is local-only validation; backend ingest, detection and
            correlation are available only through the authorized live collector workflow at this time.
          </div>
        </Panel>
      </PageBody>
    </>
  )
}

function FormatCard({
  icon,
  name,
  desc,
}: {
  icon: React.ReactNode
  name: string
  desc: string
}) {
  return (
    <div className="rounded-md border border-[#232836] bg-[#0f1218] p-2.5">
      <div className="flex items-center gap-1.5 text-[12px] font-medium text-slate-200">
        {icon} {name}
      </div>
      <div className="mt-1 text-[10.5px] leading-snug text-slate-500">{desc}</div>
    </div>
  )
}

function Row({ label, value, ok }: { label: string; value: string; ok?: boolean }) {
  return (
    <div className="flex items-center justify-between border-b border-[#1c212c] pb-1.5 last:border-0">
      <span className="text-slate-500">{label}</span>
      <span className={ok ? 'text-green-300' : 'text-slate-500'}>{value}</span>
    </div>
  )
}
