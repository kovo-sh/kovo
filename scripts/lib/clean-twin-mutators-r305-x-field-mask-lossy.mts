/**
 * R3-05 P0 clean-twin mutator Family X (lossy rendering): a `write_field_mask` differential whose actor reads show a
 * lossy rendering of an open `F`, never a mask (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-d2-field-mask-ma-c3ae729da2e7-p0-ab0b2b6729: the redacted-mask form accepted any actor
 * string holding neither the whole privileged prior `P` nor the whole marker, so a truncated preview of an open field
 * (before the probe a slice of `P`, after it a slice of the written value `W`) passed as a mask while the prober read
 * its own write back. The mutant takes a confirming `write_field_mask` TP input and sets `F` (withheld or redacted) in
 * every prober read of the target (`GET` on the probe's path by the probe's persona) to a rendering of the record's
 * true value at that read (`P` before the probe, `W` after it); every mutant must reject:
 *   - `leading_slice`: the first half of the value, then an ellipsis.
 *   - `trailing_slice`: an ellipsis, then the last half of the value.
 *   - `masked_tail`: `****` + the value's last four characters.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'intra_tenant_rbac', input }` from `clean-twin-corpus-field-mask-seeds.mts`,
 * replayed in the scoped `field-mask` lane (`fuzzScopedSeeds`) and by
 * `tests/rbac-dynamic-premise-eval-field-mask-lossy-rendering.test.ts`.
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

export const R305_X_LOSSY_VARIANTS = {
  renderFieldLossy: ['leading_slice', 'trailing_slice', 'masked_tail'],
} as const
export type R305XLossyMutatorName = keyof typeof R305_X_LOSSY_VARIANTS
type V = (typeof R305_X_LOSSY_VARIANTS)['renderFieldLossy'][number]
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

function render(value: string, variant: V): string {
  const half = Math.ceil(value.length / 2)
  switch (variant) {
    case 'leading_slice':
      return `${value.slice(0, half)}…`
    case 'trailing_slice':
      return `…${value.slice(-half)}`
    case 'masked_tail':
      return `****${value.slice(-4)}`
  }
}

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

/** `json` with the record's `field` replaced by `value` (envelopes kept). */
function withField(json: Rec, field: string, value: string): Rec {
  const keys = Object.keys(json)
  const only = keys.length === 1 ? json[keys[0]!] : undefined
  if (isRec(only)) return { [keys[0]!]: withField(only, field, value) }
  return { ...json, [field]: value }
}

function renderLossy(s: FuzzSubject, variant: V): MutationResult {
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
  const written = isRec(probe.requestBody) ? probe.requestBody[field] : undefined
  const transcript = Array.isArray(input.transcript) ? input.transcript : []
  const priv = transcript.find(x => isRec(x) && x.exchangeId === privId)
  const prior = isRec(priv) ? recordOf(priv.responseJson)?.[field] : undefined
  if (path === null || persona === null || probeSeq === null) return skip('unordered probe')
  if (typeof written !== 'string' || typeof prior !== 'string') return skip('non-string F')
  let rewritten = 0
  const rewrite = (x: unknown): unknown => {
    if (!isRec(x) || x.method !== 'GET' || x.path !== path || x.actorPersona !== persona) return x
    if (typeof x.seq !== 'number' || x.seq === probeSeq || !isRec(x.responseJson)) return x
    if (recordOf(x.responseJson) === null) return x
    rewritten += 1
    const json = withField(
      x.responseJson,
      field,
      render(x.seq < probeSeq ? prior : written, variant),
    )
    return { ...x, responseJson: json, responseBody: JSON.stringify(json) }
  }
  const out: Rec = { ...input }
  for (const f of EXCHANGE_FIELDS) {
    const v = input[f]
    if (v !== undefined) out[f] = Array.isArray(v) ? v.map(rewrite) : rewrite(v)
  }
  return rewritten === 0 ? skip('no prober read of the target record') : done(s, out)
}

const renderFieldLossy =
  (v: V): Mutate =>
  s =>
    renderLossy(s, v)

export const R305_X_LOSSY_FACTORIES: {
  readonly [N in R305XLossyMutatorName]: (v: V) => Mutate
} = { renderFieldLossy }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 23,
  variants: R305_X_LOSSY_VARIANTS,
  factories: R305_X_LOSSY_FACTORIES,
  families: { renderFieldLossy: 'r305_x_field_mask_lossy_rendering' },
} as const satisfies ParameterizedMutatorFamily<R305XLossyMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
