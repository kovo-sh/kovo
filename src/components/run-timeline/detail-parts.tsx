/** Building blocks shared by the step pages of every phase. */
import type { ReactNode } from 'react'
import { cn, RW } from '../run/tw.ts'

export type FactRow = readonly [string, ReactNode]

export const NOTE = 'm-0 text-[12.5px] leading-[19px] text-fg-muted'
export const PRE = cn(RW.pre, 'm-0 max-h-none whitespace-pre-wrap text-[12px] leading-[18px]')

export function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex min-w-0 flex-col gap-2">
      <h2 className="m-0 text-[12.5px] font-medium text-fg-muted">{title}</h2>
      {children}
    </section>
  )
}

export function Facts({ rows }: { rows: readonly FactRow[] }) {
  return (
    <dl className="m-0 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-[12.5px]">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-fg-subtle">{label}</dt>
          <dd className="m-0 text-fg [overflow-wrap:anywhere]">{value}</dd>
        </div>
      ))}
    </dl>
  )
}
