/**
 * What the host says of a proof it sealed for the policy review: whose request, on which operation, on which access-control
 * claims, in which round. The one spelling of it, for the board event, the `sealed=` cell of `kovo-board open` / `claim` and
 * the `[host seal]` lines of a turn boundary. Raw facts (Harness Law 3): nothing is refused or held back on one.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import { inertText } from './inert-line-text.ts'
import { anchoredRouteOf } from './scoped-operation-spelling.ts'
import { assertNever } from './seam-contracts.ts'

export interface PolicySealFact {
  readonly workerId: string
  /** `<worker>:p<N>`. */
  readonly roundId: string
  /** `null`: the host attests no origin for its probe. */
  readonly origin: CanonicalOrigin | null
  readonly operationKey: CanonicalOperationKey
  /** `operationKey` by its route (`LeadRouteReader.operationOf`): what a session is told is sealed. */
  readonly operation: CanonicalOperationKey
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

/** What a standing seal means for the next proof there, beside every `sealed=` cell a prover reads at a turn or a verdict. */
export const QUEUED_FOR_REVIEW =
  'already queued for Tier-2 policy review, so repeating the same prove (same operation, persona, claim) adds no new ' +
  'evidence; no other class of flaw is sealed, and another persona or a request past a refusal is judged as usual'

/** `GET http://svc-a/items/:id`, the operation a seal is on; it is target text, so it is spelled inert. */
function sealedOperationOf({ origin, operation: route }: PolicySealFact): string {
  return inertText(anchoredRouteOf({ origin, route }) ?? route, ' ')
}

/** The board line of a seal, its number left out. */
export const policySealedLine = (seal: PolicySealFact): string =>
  `policy_sealed access control on ${sealedOperationOf(seal)} by ${seal.workerId}: ${sealsText([seal])}`

/**
 * Why a session is told of a seal: a lead it follows or the row of the open work it is on names the operation, it left a
 * proof of its own open there, or it sealed the operation itself in a conversation a checkpoint closed.
 */
export type SealNoticeSubject =
  | { readonly kind: 'lead'; readonly seq: number; readonly state: string }
  | { readonly kind: 'frontier_row' }
  | { readonly kind: 'own_proof' }
  | { readonly kind: 'earlier_proof' }

/** The seals, its own included, a session was not shown yet beside one subject. */
export interface SealNotice {
  readonly subject: SealNoticeSubject
  readonly seals: readonly PolicySealFact[]
}

function subjectText(subject: SealNoticeSubject): string {
  switch (subject.kind) {
    case 'lead':
      return `#${subject.seq} [${subject.state}]`
    case 'frontier_row':
      return '[the open-work row you hold]'
    case 'own_proof':
      return '[you sent a proof there]'
    case 'earlier_proof':
      return '[proved by you before this conversation]'
    default:
      return assertNever(subject, 'SealNoticeSubject')
  }
}

/** The notices as raw facts, one line per subject and sealed operation (`null`: none). */
export function formatSealNotices(notices: readonly SealNotice[]): string | null {
  if (notices.length === 0) return null
  return [
    '[host seal] access control already sealed on operations you work on, by you or another worker ' +
      `(${QUEUED_FOR_REVIEW}):`,
    ...notices.flatMap(({ subject, seals }) =>
      [...Map.groupBy(seals, sealedOperationOf)].map(([operation, on]) =>
        [subjectText(subject), operation, ...sealedCells(on)].join(' '),
      ),
    ),
  ].join('\n')
}
