/**
 * C108 Wave 0 (Change 1): the typed visibility denial a negative control or a same-tenant entitlement cites
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 *
 * A principal is DENIED visibility of the probe's target only on one of two wire shapes:
 *  - `bound_denial`: the application's own credited `403` / non-gone `404` answer to the probe's exact request with
 *    only the principal changed (`assessBoundDenialControl`).
 *  - `corroborated_row_withheld`: a served collection read of that principal that omits the probe's entity row, PAIRED
 *    with that principal's canonical `bound_denial` of the probe's exact request, host-ordered BEFORE the probe.
 * A withheld row is NEVER a denial on its own (there is deliberately no standalone `row_withheld` arm): a per-user
 * filtered list (a feed, an inbox, "my items") omits every row its reader did not author, so an absent row shows only
 * the list's implicit filter, never that the reader is refused the entity. The canonical denial is what proves; the
 * row corroborates it and binds it to the same principal on the same origin. R3-05: every leg fails closed (an
 * unreadable list body, a list that shows the probe's entity handle anywhere, an unpositional probe document).
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import {
  assessBoundDenialControl,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type DenialPremiseGap,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { bindCreatedEntity, type CodecPath, type EntityHandle } from './entity-binding.ts'

/** A cited visibility denial of the probe's target by one control principal (module doc). */
export type VisibilityDenial<A = CustodyArm> =
  | { readonly kind: 'bound_denial'; readonly ctrl: A }
  | {
      readonly kind: 'corroborated_row_withheld'
      /** The principal's canonical bound denial of the probe's exact request, before the probe. */
      readonly canonical: A
      /** The same principal's served collection read that omits the probe's entity row. */
      readonly list: A
      /** Where the probe's served JSON document carries its entity handle. */
      readonly entityPath: CodecPath
    }

/** Why a withheld row does not corroborate its canonical denial (the canonical leg's own gap is `denial_unbound`). */
export type RowWithheldGap =
  | 'visibility_row_canonical_after_probe'
  | 'visibility_row_list_unbound'
  | 'visibility_row_list_not_whole'
  | 'visibility_row_list_not_served'
  | 'visibility_row_list_not_positional'
  | 'visibility_row_probe_entity_unbound'
  | 'visibility_row_not_withheld'

export type VisibilityVerdict =
  | { readonly kind: 'visibility_denied' }
  /** The `bound_denial` (or a row's canonical leg) is no bound denial of the probe's request. */
  | { readonly kind: 'denial_unbound'; readonly gap: DenialPremiseGap }
  | { readonly kind: 'row_uncorroborated'; readonly gap: RowWithheldGap }

/** The control principal is wire-contradicted against the probe's (two different credentials). */
export const PRINCIPAL_CONTRAST = all(
  need(
    { kind: 'neg_control', a: 'probe', ctrl: 'ctrl', dimension: 'principal' },
    'principal_not_contrasted',
  ),
)
const ROW_CANONICAL_FIRST = need(
  { kind: 'before', a: 'canonical', b: 'probe' },
  'visibility_row_canonical_after_probe',
)
const ROW_LIST_BOUND = all(
  need(
    { kind: 'same', a: 'canonical', b: 'list', axis: ['origin', 'principal'] },
    'visibility_row_list_unbound',
  ),
  need({ kind: 'whole', a: 'list' }, 'visibility_row_list_not_whole'),
)

const DENIED: VisibilityVerdict = Object.freeze({ kind: 'visibility_denied' })
const unbound = (gap: DenialPremiseGap): VisibilityVerdict =>
  Object.freeze({ kind: 'denial_unbound', gap })
const uncorroborated = (gap: RowWithheldGap): VisibilityVerdict =>
  Object.freeze({ kind: 'row_uncorroborated', gap })

/** The one sealed response `content-type` value, compared verbatim (`null`: unobserved or repeated; `''`: absent). */
export function responseContentType(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const values = p.view.wireHeaders(arm.ref, 'response', 'content-type')
  if ('kind' in values || values.length > 1) return null
  return values.length === 0 ? '' : p.view.read(values[0]!)
}

/**
 * The probe's entity handle at `path` of its served JSON document. R3-05: the decode folds a repeated key last-wins, so
 * the bound handle must also walk present on the raw-wire plane (a repeated-key body never walks: fail closed).
 */
function probeHandle(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  path: CodecPath,
): EntityHandle | null {
  const res = p.view.responseJson(probe.ref)
  if ('kind' in res) return null
  const entity = bindCreatedEntity({ kind: 'json', root: p.view.read(res) }, path)
  if (!entity.ok) return null
  const walk = p.view.walkPayload(probe.ref, 'response', entity.binding.handle.value)
  return walk.kind === 'present' && 'credited' in p.view.foldWalkForCredit(walk, 'present')
    ? entity.binding.handle
    : null
}

/** The handle's typed scalar spellings (a string id may sit in the list as a number, and back). */
function handleScalars(h: EntityHandle): readonly (string | number)[] {
  if (h.kind === 'number') return [h.value, String(h.value)]
  const n = Number(h.value)
  return Number.isSafeInteger(n) && String(n) === h.value ? [h.value, n] : [h.value]
}

/**
 * Whether the list withholds the handle: its raw body never carries the handle text, and a view-minted exhaustive walk
 * of its decoded JSON proves every typed spelling absent (an escaped spelling, a repeated key or a non-JSON body never
 * walks, so it never rules the row out).
 */
function listWithholds(
  p: FactEvidenceProjection,
  list: CustodyArm,
  handle: EntityHandle,
): RowWithheldGap | null {
  const raw = p.view.rawBodyText(list.ref, 'response')
  if ('kind' in raw) return 'visibility_row_list_not_positional'
  if (p.view.read(raw).includes(String(handle.value))) return 'visibility_row_not_withheld'
  for (const needle of handleScalars(handle)) {
    const walk = p.view.walkPayload(list.ref, 'response', needle)
    if (walk.kind === 'unwalked') return 'visibility_row_list_not_positional'
    if (!('credited' in p.view.foldWalkForCredit(walk, 'absent')))
      return 'visibility_row_not_withheld'
  }
  return null
}

function rowWithheld(
  p: FactEvidenceProjection,
  d: Extract<VisibilityDenial, { readonly kind: 'corroborated_row_withheld' }>,
  probe: CustodyArm,
): VisibilityVerdict {
  const canonical = assessBoundDenialControl(p, d.canonical, probe)
  if (canonical.kind !== 'bound_denial') return unbound(canonical.gap)
  if (!p.owns(d.list) || d.list.ref === d.canonical.ref || d.list.ref === probe.ref)
    return uncorroborated('visibility_row_list_unbound')
  const arms = {
    canonical: d.canonical.fact.exchangeId,
    list: d.list.fact.exchangeId,
    probe: probe.fact.exchangeId,
  }
  // A canonical denial after the probe can follow a revocation of a grant the probe legitimately used.
  const first = evaluateObligationTree(ROW_CANONICAL_FIRST, p.view, { arms, groups: {} })
  if (!first.ok) return uncorroborated(first.code)
  const bound = evaluateObligationTree(ROW_LIST_BOUND, p.view, { arms, groups: {} })
  if (!bound.ok) return uncorroborated(bound.code)
  if (!outcomeAdmits(foldSealedOutcome(p.view, d.list.ref), 'ok', 'credit'))
    return uncorroborated('visibility_row_list_not_served')
  const handle = probeHandle(p, probe, d.entityPath)
  if (handle === null) return uncorroborated('visibility_row_probe_entity_unbound')
  const gap = listWithholds(p, d.list, handle)
  return gap === null ? DENIED : uncorroborated(gap)
}

/**
 * Whether `denial` denies its principal visibility of the served `probe`'s target on this projection (module doc).
 * Pure and synchronous; it never judges the principal's tenancy or rank (that is the citing control / entitlement).
 */
export function assessVisibilityDenial(
  p: FactEvidenceProjection,
  denial: VisibilityDenial,
  probe: CustodyArm,
): VisibilityVerdict {
  switch (denial.kind) {
    case 'bound_denial': {
      const premise = assessBoundDenialControl(p, denial.ctrl, probe)
      return premise.kind === 'bound_denial' ? DENIED : unbound(premise.gap)
    }
    case 'corroborated_row_withheld':
      return rowWithheld(p, denial, probe)
    default:
      return assertNeverDenial(denial)
  }
}

function assertNeverDenial(d: never): never {
  throw new TypeError(`unknown visibility denial ${JSON.stringify(d)}`)
}
