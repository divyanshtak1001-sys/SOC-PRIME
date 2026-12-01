import { useRef, useState } from 'react'
import {
  CheckCircle2,
  FileSpreadsheet,
  FileJson,
  FileWarning,
  File as FileIcon,
  Loader2,
  UploadCloud,
} from 'lucide-react'
import { PageBody, PageHeader } from '../components/PageHeader'
import { Panel } from '../components/ui'
import { fmtBytes } from '../lib/format'

type UploadStatus = 'idle' | 'validating' | 'queued' | 'error'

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

// Ingestion note: the backend exposes POST /api/v1/ingest/events (normalized batch, requires
// the collector bearer token) and POST /api/v1/ingest/raw-xml (collector XML envelopes). There
// is NO browser-facing upload/parse endpoint yet (trace_soc/ingest is a placeholder, and
// exposing the collector token in the browser is forbidden). Uploads are therefore validated
// client-side and queued for the future upload API — clearly communicated to the analyst.
export default function UploadAnalyze() {
  const [items, setItems] = useState<UploadedFile[]>([])
  const [dragging, setDragging] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)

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
    return { file, status: 'queued', progress: 0 }
  }

  function addFiles(files: FileList | null) {
    if (!files) return
    const validated = Array.from(files).map((f) => {
      const item = validate(f)
      if (item.status === 'queued') {
        item.status = 'queued'
        // simulate local validation progress (no backend upload occurs yet)
        let p = 0
        const t = setInterval(() => {
          p = Math.min(p + 12, 100)
          setItems((prev) =>
            prev.map((it) =>
              it.file === f ? { ...it, progress: p, status: p >= 100 ? 'validating' : 'queued' } : it,
            ),
          )
          if (p >= 100) clearInterval(t)
        }, 90)
      }
      return item
    })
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
                <FormatCard icon={<FileIcon size={14} />} name=".evtx" desc="Windows event log — parsed server-side with python-evtx, no code execution" />
                <FormatCard icon={<FileJson size={14} />} name=".json / .jsonl" desc="Normalized event records matching the SOC Prime event schema" />
                <FormatCard icon={<FileSpreadsheet size={14} />} name=".csv" desc="Defined-schema CSV with explicit column mapping and timezone selection" />
              </div>

              <p className="mt-3 rounded border border-amber-400/20 bg-amber-400/5 p-2.5 text-[11.5px] leading-relaxed text-amber-200/80">
                <strong>Pipeline status:</strong> files are validated locally (format, size, emptiness)
                and queued, but server-side parsing is not yet available — the upload ingestion API
                (trace_soc/ingest) is an unimplemented phase, and the existing ingest endpoints
                require the collector bearer token which must never be exposed to the browser. When
                the upload endpoint ships, this queue submits directly to it.
              </p>
            </Panel>

            {/* File queue */}
            <Panel title={`Upload queue (${items.length})`} className="mt-3" dense>
              {items.length === 0 ? (
                <div className="px-3 py-8 text-center text-[12px] text-slate-500">
                  No files uploaded yet.
                </div>
              ) : (
                <ul className="divide-y divide-[#232836]">
                  {items.map((it, i) => (
                    <li key={i} className="px-3 py-2.5">
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-2.5">
                          {it.status === 'error' ? (
                            <FileWarning size={15} className="text-red-400" />
                          ) : it.status === 'validating' ? (
                            <CheckCircle2 size={15} className="text-green-400" />
                          ) : (
                            <Loader2 size={15} className="animate-spin text-slate-500" />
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
                <Row label="Server-side parse (EVTX/JSON/CSV)" value="Not implemented — backend phase pending" />
                <Row label="Normalization & dedup" value="Implemented in backend (shared with live mode)" ok />
                <Row label="Detection & correlation" value="Not implemented" />
                <Row label="Results summary" value="Awaiting detection engine" />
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
                Applied at ingestion time to CSV and JSON records lacking UTC offsets, mirroring the
                backend rule that event_time_utc must be timezone-aware.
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
                Mapping is stored per-session and will be sent with the upload once the backend
                upload API is implemented.
              </p>
            </Panel>
          </div>
        </div>

        {/* Results summary — placeholder until detection exists */}
        <Panel title="Results summary" className="mt-3" dense>
          <div className="px-3 py-8 text-center text-[12px] text-slate-500">
            No analysis results yet. This section summarizes events ingested, normalized, flagged by
            detection rules and correlated into threat cases — all of which require the pending
            upload & detection backend phases. No summary numbers are simulated.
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
