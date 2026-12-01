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
    <header className="sticky top-0 z-10 flex items-center justify-between border-b border-[#232836] bg-[#0b0d12]/95 px-5 py-3 backdrop-blur">
      <div>
        <h1 className="text-[15px] font-semibold text-slate-100">{title}</h1>
        {subtitle && <p className="mt-0.5 text-[12px] text-slate-500">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  )
}

export function PageBody({ children }: { children: ReactNode }) {
  return <div className="flex-1 p-4">{children}</div>
}
