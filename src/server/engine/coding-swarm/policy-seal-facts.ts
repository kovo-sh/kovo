/**
 * What the host says of a proof it sealed for the policy review: whose request, on which operation, on which access-control
 * claims, in which round. The one spelling of it, for the board event, the `sealed=` cell of `kovo-board open` / `claim` and
 * the `[host seal]` lines of a turn boundary. Raw facts (Harness Law 3): nothing is refused or held back on one.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { inertText } from './inert-line-text.ts'
import { anchoredRouteOf } from './scoped-operation-spelling.ts'

export interface PolicySealFact {
  readonly workerId: string
  /** `<worker>:p<N>`. */
  readonly roundId: string
  /** `null`: the host attests no origin for its probe. */
  readonly origin: CanonicalOrigin | null
  readonly operationKey: CanonicalOperationKey
  /** Who sent the sealed probe (`null`: the host attests nobody). */
  readonly persona: string | null
  /** The access-control claims it sealed (`[]`: it sealed another class of flaw). */
  readonly claims: readonly string[]
}

/** `mia:tenancy_canary`: two seals of one subject and the same claims say one thing. */
export const sealSubjectOf = ({ persona, claims }: PolicySealFact): string =>
  `${persona ?? '?'}:${claims.join('+')}`

/** `mia:tenancy_canary(w2:p1),ada:access_control(w3:p2)`: each distinct subject and the first round that sealed it. */
const sealsText = (seals: readonly PolicySealFact[]): string => {
  const first = new Map<string, string>()
  for (const seal of seals) {
    const subject = sealSubjectOf(seal)
    if (!first.has(subject)) first.set(subject, `${subject}(${seal.roundId})`)
  }
  return [...first.values()].join(',')
}

/** `sealed=mia:tenancy_canary(w2:p1)` (`[]`: no access-control claim is sealed there). */
export const sealedCells = (seals: readonly PolicySealFact[]): string[] =>
  seals.length === 0 ? [] : [`sealed=${sealsText(seals)}`]

/** The board line of a seal, its number left out; the operation is target text, so it is spelled inert. */
export function policySealedLine(seal: PolicySealFact): string {
  const { origin, operationKey, workerId } = seal
  const on = inertText(anchoredRouteOf({ origin, route: operationKey }) ?? operationKey, ' ')
  return `policy_sealed access control on ${on} by ${workerId}: ${sealsText([seal])}`
}

/** One lead a session follows, and the seals on its routes, its own included, it was not shown yet. */
export interface LeadSealNotice {
  readonly seq: number
  readonly state: string
  readonly seals: readonly PolicySealFact[]
}

/** The notices as raw facts, one line per lead (`null`: none). */
export function formatLeadSealNotices(notices: readonly LeadSealNotice[]): string | null {
  if (notices.length === 0) return null
  return [
    '[host seal] access control sealed for the policy review on the routes of your leads, by you or another worker (a seal ' +
      'says nothing of another class of flaw there):',
    ...notices.map(n => `#${n.seq} [${n.state}] ${sealedCells(n.seals).join('')}`),
  ].join('\n')
}
