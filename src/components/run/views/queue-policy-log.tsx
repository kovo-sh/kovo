// The queue's decided items: what the operator decided, then the requests the approval policy decided, allowed and
// denied apart (a local lab refuses some requests by rule, and those are stored as automatic decisions too).
import type { ReactNode } from 'react'
import { useDecisions } from '../decisions.tsx'
import { Icon } from '../icons.tsx'
import type { QueueItem } from '../model.ts'
import { policyDecisionOf } from '../policy-decision.ts'

const GROUPS = [
  {
    decision: 'allowed',
    title: 'Allowed by policy',
    note: 'Active test requests the policy approved automatically',
  },
  {
    decision: 'denied',
    title: 'Denied by policy',
    note: 'Requests the policy refused automatically',
  },
] as const

export function DoneRows({
  items,
  render,
}: {
  items: QueueItem[]
  render: (it: QueueItem) => ReactNode
}) {
  const q = useDecisions()
  const decided = items.map(it => ({ it, policy: q.get(it.key) ? null : policyDecisionOf(it) }))
  return (
    <>
      {decided.filter(d => d.policy === null).map(d => render(d.it))}
      {GROUPS.map(g => {
        const rows = decided.filter(d => d.policy === g.decision)
        if (!rows.length) return null
        return (
          <div key={g.decision} data-policy-group={g.decision}>
            <div className="flex h-[30px] items-center gap-2 border-b border-line bg-[color-mix(in_srgb,var(--sunk)_55%,transparent)] pl-11 pr-[18px] text-[12px] font-medium text-fg-muted">
              <Icon name="shield" className="text-fg-subtle" />
              <span className="flex-none">{g.title}</span>
              <span className="font-normal tabular-nums text-fg-subtle">{rows.length}</span>
              <span className="truncate font-normal text-fg-subtle">{g.note}</span>
            </div>
            {rows.map(d => render(d.it))}
          </div>
        )
      })}
    </>
  )
}
