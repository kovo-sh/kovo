/** Building blocks shared by the step pages of every phase. */
import { Fragment, type ReactNode } from 'react'
import { plural } from '../../../../src/components/run/format.ts'
import { cn, RW } from '../../../../src/components/run/tw.ts'
import type { LongText } from '../../shared.ts'
import { LongTextView } from './long-text.tsx'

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

/** What a table column keeps on average, in pixels, before the table scrolls sideways. */
const COLUMN_MIN = 90

export function Table({
  head,
  rows,
}: {
  head: readonly string[]
  rows: readonly (readonly ReactNode[])[]
}) {
  const cell = 'border-0 border-b border-line px-2.5 py-1.5 text-left align-top'
  return (
    <div className="max-w-[900px] overflow-x-auto rounded-control border border-line">
      <table
        className="w-full border-collapse text-[12.5px]"
        // Its cells break anywhere, so without this a narrow panel would squeeze them instead of scrolling.
        style={{ minWidth: head.length * COLUMN_MIN }}
      >
        <thead className="bg-sunk text-fg-muted">
          <tr>
            {head.map(name => (
              <th key={name} className={cn(cell, 'font-medium')}>
                {name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index} className="last:[&>td]:border-b-0">
              {row.map((value, column) => (
                <td key={head[column]} className={cn(cell, 'text-fg [overflow-wrap:anywhere]')}>
                  {value}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** A text under its title. How long a folded one is, its button says. */
export function Text({ title, text }: { title: string; text: LongText }) {
  const size = typeof text === 'string' && text ? `, ${plural(text.length, 'character')}` : ''
  return (
    <Block title={title + size}>
      {text ? (
        <LongTextView as="pre" text={text} className={PRE} />
      ) : (
        <p className={NOTE}>None.</p>
      )}
    </Block>
  )
}

/** A plain sentence with Kovo's own code beside it, or the bare code when no sentence is known. */
export function Explained({ text, code }: { text: string | null; code: string }) {
  if (text === null) return <Code text={code} />
  return (
    <>
      {text}{' '}
      <small data-code="" className="text-[11px] text-fg-subtle">
        <Code text={code} />
      </small>
    </>
  )
}

/** A snake_case token, wrapped only after an underscore. */
export const Code = ({ text }: { text: string }) => (
  <span className="[overflow-wrap:normal]">
    {text.split('_').map((part, index) => (
      <Fragment key={index}>
        {index > 0 && (
          <>
            _<wbr />
          </>
        )}
        {part}
      </Fragment>
    ))}
  </span>
)
