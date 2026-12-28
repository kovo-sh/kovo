/**
 * How a case file states the refusals its sibling routes recorded (`sibling-facts.ts` selects them): raw host facts under
 * one heading per structural class, never a conclusion.
 */
import type { CaseForkLabel } from './case-fork-label.ts'
import type { WithheldOutcome } from './denial-object-binding.ts'
import type { DenialScope, RefusedParty } from './sibling-facts.ts'

/** One party of the claim: a neutral persona token, and the token of the tenant the harness configured for it. */
export interface CaseParty {
  readonly persona: string
  readonly tenant: string
}

/** One side of an observed denial as shown to the attorney: neutral party, redacted path, raw status. */
export interface CaseObservedExchange {
  readonly party: CaseParty
  readonly path: string
  readonly status: number
  /** Read by the span-claim check alone. */
  readonly fork: CaseForkLabel
}

/** A same-origin sibling route that refused a persona (raw wire only). */
export type CaseObservedDenial = {
  readonly refusedParty: RefusedParty
  /** What the refused request named relative to the probe. */
  readonly scope: DenialScope
  readonly operation: string
  readonly refused: CaseObservedExchange
  /** Another persona's answer to the same request; `none`: the run recorded no such answer. */
  readonly served: CaseObservedExchange | 'none'
} & (
  | { readonly outcome: Exclude<WithheldOutcome, 'redirected'> }
  /** `location`: where the redirect sent the reader, as recorded. */
  | { readonly outcome: 'redirected'; readonly location: string }
)

export const partyLine = (p: CaseParty | 'none'): string =>
  p === 'none' ? 'none' : `persona=${p.persona} config_tenant=${p.tenant}`

const observedLine = (label: string, x: CaseObservedExchange): string =>
  `    ${label}: ${partyLine(x.party)} path=${JSON.stringify(x.path)} status=${x.status}`

const denialRows = (denials: readonly CaseObservedDenial[]): string[] =>
  denials.flatMap(d => [
    `  operation: ${d.operation}`,
    `${observedLine(d.outcome, d.refused)}${
      d.outcome === 'redirected' ? ` location=${JSON.stringify(d.location)}` : ''
    } refused_party=${d.refusedParty}`,
    ...(d.served === 'none' ? [] : [observedLine('served', d.served)]),
  ])

/** One section of denials; omitted entirely when empty. */
const denialSection = (
  denials: readonly CaseObservedDenial[],
  title: readonly string[],
): readonly string[] => (denials.length === 0 ? [] : ['', ...title, ...denialRows(denials)])

/**
 * Each structural class of refusal in a section of its own, then the `404`s in theirs, so neither a missing record nor a
 * refusal of something else is ever read as a denial of the probed object.
 */
export function observedDenialLines(denials: readonly CaseObservedDenial[]): string[] {
  const shown = (outcome: WithheldOutcome, scope: DenialScope): readonly CaseObservedDenial[] =>
    denials.filter(d => d.outcome === outcome && d.scope === scope)
  const objectFree = shown('refused', 'collection_or_role')
  return [
    ...denialSection(shown('refused', 'same_object'), [
      'observed denials (host-recorded wire, same origin; the probed object was refused on another route and served to',
      'another persona; refused_party=self: this actor itself, peer: another persona of its tenant; host-shuffled order):',
    ]),
    ...denialSection(shown('redirected', 'same_object'), [
      'redirect refusals (host-recorded wire, same origin; another route answered a read of the probed object with a 302 to',
      'another page of the application, neither a login page nor the object, while the identical request served it to another',
      'persona; a redirect states no reason: read the handler for why; host-shuffled order):',
    ]),
    ...denialSection(shown('refused', 'owner_query'), [
      'owner-filtered refusals (host-recorded wire, same origin; this actor was refused a read of a collection the probed',
      'route names, filtered by an id the probed record itself held before the probed request; without a served line the run',
      'recorded no other persona being served it; host-shuffled order):',
    ]),
    ...denialSection(shown('refused', 'parent_object'), [
      'parent-object refusals (host-recorded wire, same origin; this actor was refused an object the probed request or its',
      'answer names as a parent or reference, and another persona was served it; host-shuffled order):',
    ]),
    ...denialSection(
      objectFree.filter(d => d.served !== 'none'),
      [
        'object-free refusals (host-recorded wire, same origin; this actor was refused a request that names no object of its',
        'own, and another persona was served the same request; it does not name the probed object; host-shuffled order):',
      ],
    ),
    ...denialSection(
      objectFree.filter(d => d.served === 'none'),
      [
        'unpaired object-free refusals (host-recorded wire, same origin; this actor was refused a read that names no object, of',
        'a collection the probed route names too; the run recorded no other persona being served it, so the route may refuse',
        'everyone; it does not name the probed object; host-shuffled order):',
      ],
    ),
    ...denialSection(shown('not_found', 'same_object'), [
      'not-found responses for the probed object (host-recorded wire, same origin; another persona was served it at some',
      'point of the run: deleted, absent or hidden, never an authorization denial by itself; host-shuffled order):',
    ]),
    ...denialSection(shown('not_found', 'parent_object'), [
      'not-found responses for a parent object (host-recorded wire, same origin; the probed request or its answer names it,',
      'and another persona was served it at some point of the run: deleted, absent or hidden, never an authorization denial',
      'by itself; host-shuffled order):',
    ]),
  ]
}
