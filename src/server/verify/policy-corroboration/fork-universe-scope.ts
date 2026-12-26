/**
 * Which recorded exchanges can have changed the state a set of reads was answered from. Every lab fork is its own copy of
 * the target, so what ran on one fork never touched a read of another fork or of the live target. The state never crosses,
 * but a VALUE may: a signed token shown on one fork can be presented on the next. So an exchange is set aside only when
 * every read is host-attested off its fork (the kernel's `onForeignFork`) and it handed none of them a value they sent.
 *
 * The live target is never set aside (a later fork may copy it), nor is anything of an unattested universe (fail closed).
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { handleUniverseOf, onForeignFork } from '../../kernel/support/tenancy-foreign-fork.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import { requestTextOf, responseLeavesOf } from './wire-facts.ts'

/** Where one exchange ran: the live target, one lab fork, or nowhere the host attests. */
export type StateUniverse = NonNullable<KisFact['stateUniverse']>

const UNATTESTED: StateUniverse = Object.freeze({ kind: 'unattested' })

/** A recorded broker row's universe id (`null`: unattested), or `undefined` for an exchange the run never recorded. */
export type RowUniverseReader = (exchangeId: string) => string | null | undefined

/** The universe a broker row's recorded id names; a row that records none (`null`, or no such field) is unattested. */
export function rowStateUniverseOf(rowUniverse: string | null | undefined): StateUniverse {
  if (rowUniverse === null || rowUniverse === undefined) return UNATTESTED
  return rowUniverse === CANONICAL_UNIVERSE
    ? { kind: 'canonical' }
    : { kind: 'fork', forkId: rowUniverse }
}

/** The universe a sealed fact states (none stated: unattested). */
export const stateUniverseOf = (fact: KisFact): StateUniverse => fact.stateUniverse ?? UNATTESTED

/**
 * Two exchanges answered from one state: both on the live target, both on one fork, or both unattested (an offline or
 * in-round capsule states no universe at all). An attested universe never equals an unattested one, nor a fork the live
 * target it was copied from.
 */
export function sameUniverse(a: StateUniverse, b: StateUniverse): boolean {
  switch (a.kind) {
    case 'canonical':
    case 'unattested':
      return a.kind === b.kind
    case 'fork':
      return b.kind === 'fork' && a.forkId === b.forkId
    default:
      return assertNever(a, 'StateUniverse')
  }
}

/** `read` shows the state `probe` acted on, so the two may be compared. */
export const comparableReadWith = (probe: KisFact, read: KisFact): boolean =>
  sameUniverse(stateUniverseOf(probe), stateUniverseOf(read))

/** The universe of a fact: its broker row's, unless the fact's own seal names another one (then nobody's: fail closed). */
function universeOf(fact: KisFact, rowUniverse: string | null | undefined): StateUniverse {
  const sealed = stateUniverseOf(fact)
  if (rowUniverse === undefined) return sealed
  const recorded = rowStateUniverseOf(rowUniverse)
  if (sealed.kind === 'unattested') return recorded
  return sameUniverse(sealed, recorded) ? recorded : UNATTESTED
}

/** `fact` naming the universe the broker recorded it on. */
export const withRowUniverse = (fact: KisFact, rowUniverseOf: RowUniverseReader): KisFact => ({
  ...fact,
  stateUniverse: universeOf(fact, rowUniverseOf(fact.exchangeId)),
})

/** The capsule with every fact naming its universe: a round sealed on its own ticks states none. */
export const withRowUniverses = (
  snapshot: KernelInputSnapshotV1,
  rowUniverseOf: RowUniverseReader,
): KernelInputSnapshotV1 => ({
  ...snapshot,
  facts: snapshot.facts.map(f => withRowUniverse(f, rowUniverseOf)),
})

/** `f` ran on a lab fork that every one of `reads` is attested off: its state reached none of them. */
export function ranOnForeignFork(f: KisFact, reads: readonly KisFact[]): boolean {
  return (
    handleUniverseOf(toOracleExchange(f)).kind === 'fork' &&
    onForeignFork(toOracleExchange(f), reads.map(toOracleExchange))
  )
}

const isTokenChar = (c: string): boolean =>
  c.toLowerCase() !== c.toUpperCase() ||
  (c >= '0' && c <= '9') ||
  c === '-' ||
  c === '_' ||
  c === '.'

/** The runs of word characters in folded text (a dotted signed token stays one). */
function tokensOf(text: string): ReadonlySet<string> {
  const spaced = Array.from(text, c => (isTokenChar(c) ? c : ' ')).join('')
  return new Set(spaced.split(' ').filter(Boolean))
}

/** The prefix every sealed credential shares, whichever spelling sealed it (`kis-fp:` / `kis-fp-`). */
const SEALED_CREDENTIAL = 'kis-fp'

/** Every string and number an answer shows, folded (a bare `{"ok":true}` shows none); `null`: it cannot be read whole. */
function shownValuesOf(f: KisFact): readonly string[] | null {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return null
  const parsed =
    f.responseBody === undefined && f.responseJson !== undefined
      ? { ok: true as const, value: f.responseJson }
      : parseJsonSafe(f.responseBody)
  if (parsed.ok) {
    try {
      return scalarLeaves(parsed.value).flatMap(([, value]) =>
        typeof value === 'boolean' ? [] : [String(value).toLowerCase()],
      )
    } catch (err) {
      if (err instanceof NonAuthzLeafDepthExceededError) return null
      throw err
    }
  }
  if (f.responseBody?.trim() === '' || statusFramesNoContent(f.status)) return []
  const answer = responseLeavesOf(f)
  return answer.kind === 'markup' ? [...answer.leaves.values()] : null
}

/**
 * Whether `f` may have handed one of `reads` a value it sent: a token of the answer that `f` itself never sent. An answer
 * that cannot be read whole, or that issued a credential (a sealed one no longer compares), counts as handing one. A
 * `Set-Cookie` does not: the host keeps each fork's sessions in that fork's own jar (`forkSessionKey`).
 */
function mayHandValueTo(f: KisFact, reads: readonly KisFact[]): boolean {
  if ([...CREDENTIAL_HEADERS].some(name => headerCI(f.responseHeaders, name) !== '')) return true
  const values = shownValuesOf(f)
  if (values === null) return true
  const sent = requestTextOf(f)
  const location = headerCI(f.responseHeaders, 'location').toLowerCase()
  const shown = [...values, location]
  if (shown.some(v => v.includes(REDACTED) || (v.includes(SEALED_CREDENTIAL) && !sent.includes(v))))
    return true
  const own = tokensOf(sent)
  const issued = [...tokensOf(shown.join('\n'))].filter(token => !own.has(token))
  if (issued.length === 0) return false
  return reads.some(read => {
    const carried = tokensOf(requestTextOf(read))
    return issued.some(token => carried.has(token))
  })
}

/** Whether what `f` did may have changed what `reads` were answered, by the shared state or by a value it handed on. */
export const mayHaveReached = (f: KisFact, reads: readonly KisFact[]): boolean =>
  !ranOnForeignFork(f, reads) || mayHandValueTo(f, reads)
