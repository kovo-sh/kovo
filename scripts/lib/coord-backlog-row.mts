/**
 * What a backlog row can be, what can happen to it, and what follows. `moveRow` is the only writer of `status`, `claimedBy`,
 * `landedSha` and `resolutionNote` on a stored row; the file keeps those fields, so older programs read and write it too.
 */
import { mapResult, type Result } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  machine,
  states,
  take,
} from '../../src/server/interlock/machine.ts'
import type { BacklogItem } from './coord-backlog.mts'
import { assertNever } from './merge-infra-verdict.mts'

const text: Field<string> = {
  read: raw => {
    if (typeof raw === 'string' && raw !== '') return raw
    throw new Error(`Not a text: ${JSON.stringify(raw)}`)
  },
}

const Row = states('scripts.coord-backlog-row.Row', {
  Open: {},
  Claimed: { by: text },
  /** Claimed in a row that does not say by whom. */
  ClaimedByUnknown: {},
  Done: {},
  Landed: { sha: text },
  /** Closed without a landing, with the reason. */
  Dropped: { why: text },
})
type Row = AnyOf<typeof Row>

export const On = events('scripts.coord-backlog-row.On', {
  Claim: { by: text },
  /** The claimer, or the drainer for a claim of its own that nothing works on, gives it back. */
  Release: { by: text },
  /** An operator gives it back, whoever holds it. */
  ReleaseAny: {},
  Finish: {},
  Land: { sha: text },
  Drop: { why: text },
})
export type On = AnyOf<typeof On>

export type Refusal = 'not_open' | 'not_claimed' | 'already_done'

const ends = {
  Finish: () => Row.Done(),
  Land: (_: Row, e: { readonly sha: string }) => Row.Landed(e),
  Drop: (_: Row, e: { readonly why: string }) => Row.Dropped(e),
} as const
const over = {
  Claim: 'not_open',
  Release: 'not_claimed',
  ReleaseAny: 'not_claimed',
  Finish: ignore,
  Land: 'already_done',
  Drop: 'already_done',
} as const

const row = machine<typeof Row, typeof On, Refusal>(Row, On, {
  Open: {
    restarted: ignore,
    on: {
      ...ends,
      Claim: (_, e) => Row.Claimed(e),
      Release: 'not_claimed',
      ReleaseAny: 'not_claimed',
    },
  },
  Claimed: {
    restarted: ignore, // no process owns the file: the drainer's tick sends Release for what a dead one left
    on: {
      ...ends,
      Claim: (s, e) => (s.by === e.by ? ignore : 'not_open'),
      Release: (s, e) => (s.by === e.by ? Row.Open() : 'not_claimed'),
      ReleaseAny: () => Row.Open(),
    },
  },
  ClaimedByUnknown: {
    restarted: ignore,
    on: {
      ...ends,
      Claim: 'not_open',
      Release: 'not_claimed',
      ReleaseAny: () => Row.Open(),
    },
  },
  Done: { restarted: ignore, on: over },
  Landed: {
    restarted: ignore,
    on: { ...over, Land: (s, e) => (s.sha === e.sha ? ignore : 'already_done') },
  },
  Dropped: { restarted: ignore, on: over },
})

function stateOf(item: BacklogItem): Row {
  switch (item.status) {
    case 'open':
      return Row.Open()
    case 'claimed':
      return item.claimedBy === undefined
        ? Row.ClaimedByUnknown()
        : Row.Claimed({ by: item.claimedBy })
    case 'done':
      if (item.landedSha !== undefined) return Row.Landed({ sha: item.landedSha })
      return item.resolutionNote === undefined
        ? Row.Done()
        : Row.Dropped({ why: item.resolutionNote })
    default:
      return assertNever(item.status)
  }
}

function stored(item: BacklogItem, to: Row, updatedAt: string): BacklogItem {
  const { claimedBy: _, ...unclaimed } = item
  switch (to.kind) {
    case 'Open':
      return { ...unclaimed, status: 'open', updatedAt }
    case 'Claimed':
      return { ...item, status: 'claimed', claimedBy: to.by, updatedAt }
    case 'ClaimedByUnknown':
      return { ...unclaimed, status: 'claimed', updatedAt }
    case 'Done':
      return { ...item, status: 'done', updatedAt }
    case 'Landed':
      return { ...item, status: 'done', landedSha: to.sha, updatedAt }
    case 'Dropped':
      return { ...item, status: 'done', updatedAt, resolutionNote: to.why }
    default:
      return assertNever(to)
  }
}

/** The row after `event` (the same object when nothing changes), or why not. */
export function moveRow(item: BacklogItem, event: On, at: string): Result<BacklogItem, Refusal> {
  let next = item
  const moved = take(stateOf(item), row.decide(stateOf(item), event), to => {
    next = stored(item, to, at)
  })
  return mapResult(moved, () => next)
}
