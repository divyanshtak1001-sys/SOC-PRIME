import type { ReactNode } from 'react'

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string
  subtitle?: string
  actions?: ReactNode
}) {
  return (
    <header className="sticky top-0 z-10 flex flex-col justify-between gap-2 border-b border-soc-border bg-soc-bg/95 px-5 py-3 backdrop-blur sm:flex-row sm:items-center sm:gap-3 max-sm:px-3">
      <div className="min-w-0">
        <h1 className="text-base font-semibold tracking-tight text-slate-100">{title}</h1>
        {subtitle && <p className="mt-0.5 text-[12px] leading-snug text-slate-500">{subtitle}</p>}
      </div>
      {actions && <div className="flex w-full min-w-0 flex-wrap items-center justify-start gap-2 sm:w-auto sm:shrink-0 sm:justify-end">{actions}</div>}
    </header>
  )
}

export function PageBody({ children }: { children: ReactNode }) {
  return <div className="mx-auto min-w-0 w-full max-w-[1800px] flex-1 p-4 max-sm:p-3">{children}</div>
}
