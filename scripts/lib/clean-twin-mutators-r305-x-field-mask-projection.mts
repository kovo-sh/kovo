/**
 * R3-05 P0 clean-twin mutator Family X (compact projection): a `write_field_mask` differential whose actor reads are a
 * different view of the record, never a one-field mask (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-d2-field-mask-ma-c3ae729da2e7-p0-023c0830a9: one-record binding (`sameRecord`) asked
 * only for one shared equal non-id data member and ignored every other key, so a compact projection (the id and one
 * shared member kept, another privileged member dropped beside a withheld `F`) or a non-boolean per-viewer value passed
 * as a field-level mask. The mutant takes a confirming `write_field_mask` TP input and rewrites every prober read of the
 * target (`GET` on the probe's path by the probe's persona, the probe itself excluded); every mutant must reject:
 *   - `drop_sibling`: drop the privileged record's last non-`F`, non-id member (the first data member stays shared).
 *   - `per_viewer_sibling`: render the first non-blank string data member differently for the prober.
 *   - `actor_only_member`: add a non-boolean member the privileged read never carries.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }` from `clean-twin-corpus-field-mask-seeds.mts`,
 * replayed in the scoped `field-mask` lane (`fuzzScopedSeeds`) and by `tests/crp-track-d2-field-mask-rbac.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_X_PROJECTION_VARIANTS = {
  projectFieldMaskView: ['drop_sibling', 'per_viewer_sibling', 'actor_only_member'],
} as const
export type R305XProjectionMutatorName = keyof typeof R305_X_PROJECTION_VARIANTS
type V = (typeof R305_X_PROJECTION_VARIANTS)['projectFieldMaskView'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** Every exchange-valued field of an `intra_tenant_rbac` input (single or list). */
const EXCHANGE_FIELDS = [
  'probeExchange',
  'privilegedControlExchange',
  'beforeReadExchange',
  'afterReadExchange',
  'anonExchanges',
  'transcript',
] as const

/** The record behind single-key object envelopes (`{data: record}`), or `null`. */
function recordOf(json: unknown): Rec | null {
  let node = json
  while (isRec(node)) {
    const keys = Object.keys(node)
    const only = keys.length === 1 ? node[keys[0]!] : undefined
    if (!isRec(only)) return node
    node = only
  }
  return null
}

/** `json` with its record rewritten by `edit` (envelopes kept). */
function withRecord(json: Rec, edit: (rec: Rec) => Rec): Rec {
  const keys = Object.keys(json)
  const only = keys.length === 1 ? json[keys[0]!] : undefined
  if (isRec(only)) return { [keys[0]!]: withRecord(only, edit) }
  return edit(json)
}

const isDatum = (v: unknown): boolean =>
  (typeof v === 'string' && v.trim() !== '') || (typeof v === 'number' && Number.isFinite(v))

/** The record edit of `variant` against the privileged record `priv`, or `null` when it has no sibling to vary. */
function editOf(variant: V, priv: Rec, field: string, leafId: string): ((r: Rec) => Rec) | null {
  const want = field.toLowerCase()
  // Non-`F` members that do not carry the target id itself.
  const siblings = Object.keys(priv).filter(
    k => k.toLowerCase() !== want && String(priv[k]) !== leafId,
  )
  const keep = siblings.find(k => isDatum(priv[k]))
  switch (variant) {
    case 'drop_sibling': {
      const drop = siblings.findLast(k => k !== keep)
      if (keep === undefined || drop === undefined) return null
      return r => Object.fromEntries(Object.entries(r).filter(([k]) => k !== drop))
    }
    case 'per_viewer_sibling': {
      const k = siblings.find(x => typeof priv[x] === 'string' && String(priv[x]).trim() !== '')
      if (k === undefined) return null
      return r => (Object.hasOwn(r, k) ? { ...r, [k]: `${String(priv[k])} (viewer copy)` } : r)
    }
    case 'actor_only_member': {
      const extra = 'kovoViewerOnly'
      if (Object.hasOwn(priv, extra)) return null
      return r => ({ ...r, [extra]: 'member view' })
    }
  }
}

function projectView(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
    return skip('not an intra_tenant_rbac input')
  const input = s.input
  const premise = isRec(input.premise) ? input.premise : null
  if (premise === null || premise.kind !== 'write_field_mask')
    return skip('not a write_field_mask premise')
  const field = str(premise.field),
    privId = str(premise.privReadId)
  const probe = isRec(input.probeExchange) ? input.probeExchange : null
  if (field === null || privId === null || probe === null) return skip('no field or probe')
  const path = str(probe.path),
    persona = str(probe.actorPersona),
    probeSeq = typeof probe.seq === 'number' ? probe.seq : null
  if (path === null || persona === null || probeSeq === null) return skip('unordered probe')
  const leafId = path.split('?')[0]!.split('/').filter(Boolean).at(-1) ?? ''
  const transcript = Array.isArray(input.transcript) ? input.transcript : []
  const privEx = transcript.find(x => isRec(x) && x.exchangeId === privId)
  const priv = isRec(privEx) ? recordOf(privEx.responseJson) : null
  const edit = priv === null ? null : editOf(variant, priv, field, leafId)
  if (edit === null) return skip('no privileged sibling member to vary')
  let rewritten = 0
  const rewrite = (x: unknown): unknown => {
    if (!isRec(x) || x.method !== 'GET' || x.path !== path || x.actorPersona !== persona) return x
    if (typeof x.seq !== 'number' || x.seq === probeSeq || !isRec(x.responseJson)) return x
    if (recordOf(x.responseJson) === null) return x
    rewritten += 1
    const json = withRecord(x.responseJson, edit)
    return { ...x, responseJson: json, responseBody: JSON.stringify(json) }
  }
  const out: Rec = { ...input }
  for (const f of EXCHANGE_FIELDS) {
    const v = input[f]
    if (v !== undefined) out[f] = Array.isArray(v) ? v.map(rewrite) : rewrite(v)
  }
  return rewritten === 0 ? skip('no prober read of the target record') : done(s, out)
}

const projectFieldMaskView =
  (v: V): Mutate =>
  s =>
    projectView(s, v)

export const R305_X_PROJECTION_FACTORIES: {
  readonly [N in R305XProjectionMutatorName]: (v: V) => Mutate
} = { projectFieldMaskView }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 23,
  variants: R305_X_PROJECTION_VARIANTS,
  factories: R305_X_PROJECTION_FACTORIES,
  families: { projectFieldMaskView: 'r305_x_field_mask_compact_projection' },
} as const satisfies ParameterizedMutatorFamily<R305XProjectionMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
