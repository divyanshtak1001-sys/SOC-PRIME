import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError } from './api'

// Simple loading / error / data state hook for GET-style API calls
export function useApi<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs?: number) {
  const [data, setData] = useState<T | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const mounted = useRef(true)
  const requestId = useRef(0)
  const run = useCallback(
    async (silent = false) => {
      // Allow a new filter/refresh request to supersede an older one. Only the latest
      // response may update state, preventing stale results from replacing current data.
      const currentRequest = ++requestId.current
      if (!silent) setLoading(true)
      try {
        const d = await fn()
        if (!mounted.current || currentRequest !== requestId.current) return
        setData(d)
        setError(null)
        setLastUpdated(new Date())
      } catch (e) {
        if (!mounted.current || currentRequest !== requestId.current) return
        setError(e instanceof ApiError ? e.message : String(e))
      } finally {
        if (mounted.current && currentRequest === requestId.current) setLoading(false)
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    deps,
  )

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      requestId.current += 1
    }
  }, [])

  useEffect(() => {
    void run()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)

  useEffect(() => {
    if (!pollMs) return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      if (document.visibilityState === 'visible') await run(true)
      if (!cancelled) timer = setTimeout(() => void poll(), pollMs)
    }
    timer = setTimeout(() => void poll(), pollMs)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pollMs])

  return { data, loading, error, lastUpdated, refresh: run }
}
