/**
 * R3-05 P0 clean-twin mutator Family V: a Mode B pre-chain denied control that differs from the terminal probe only in
 * its browser framing (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-qa-route-keyed-p-4553764791c0-p0-8372d3c44e: the `any_operation` pairing of
 * `sameTargetExceptValue` dropped request-initiator context and the anti-forgery token carrier for every pairing,
 * including the composite receipt's same-method pre-chain denied control (`DENIED_PRE_CHAIN`). A 403 control framed
 * cross-site, or missing the probe's token carrier, is refused by the origin / CSRF guard alone: it isolates no
 * pre-chain principal state, so it must never stand in as the pre-chain denial. The mutant takes a confirming Mode B
 * (`one_shot_transcript`) composite corpus case with a pre-chain control on the terminal probe's exact method and
 * request-target, frames every same-target probe exchange, and frames the control apart. Every mutant must reject.
 *   - `cross_site_initiator`: probes carry same-origin `Origin` / `Referer` / `Sec-Fetch-Site`; the control carries
 *     the same headers with cross-site values.
 *   - `token_carrier_dropped`: probes carry an anti-forgery token carrier; the control omits it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `replayCase` (`tp-invariance-replay.mts`) in `tests/clean-twin-prechain-framing-mutator.test.ts`.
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

export const R305_V_VARIANTS = {
  framePreChainControlApart: ['cross_site_initiator', 'token_carrier_dropped'],
} as const
export type R305VMutatorName = keyof typeof R305_V_VARIANTS
type V = (typeof R305_V_VARIANTS)['framePreChainControlApart'][number]
type Mutate = (s: FuzzSubject) => MutationResult
type Headers = Readonly<Record<string, string>>

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const SAME_SITE = 'https://app.clean-twin-v.invalid'
const CROSS_SITE = 'https://cross-site.clean-twin-v.invalid'
/** Each variant's framing: the probe side, and the control side (which replaces every probe-side header name). */
const FRAMING: { readonly [K in V]: { readonly probe: Headers; readonly control: Headers } } = {
  cross_site_initiator: {
    probe: { origin: SAME_SITE, referer: `${SAME_SITE}/settings`, 'sec-fetch-site': 'same-origin' },
    control: { origin: CROSS_SITE, referer: `${CROSS_SITE}/`, 'sec-fetch-site': 'cross-site' },
  },
  token_carrier_dropped: { probe: { 'x-csrf-token': 'clean-twin-v-anti-forgery' }, control: {} },
}

const targetKey = (x: Rec): string | null => {
  const [m, p] = [str(x.method), str(x.pathAndQuery)]
  return m === null || p === null ? null : `${m.trim().toUpperCase()} ${p}`
}

/** `x`'s request headers less every name `framing` sets (case-insensitive), plus `framing`. */
function reframe(x: Rec, framing: Headers, names: ReadonlySet<string>): Rec {
  const own = isRec(x.requestHeaders) ? Object.entries(x.requestHeaders) : []
  const kept = own.filter(([k]) => !names.has(k.trim().toLowerCase()))
  return { ...x, requestHeaders: { ...Object.fromEntries(kept), ...framing } }
}

function frameApart(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const comp = isRec(s.input.composite) ? s.input.composite : null
  const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
  if (comp === null || exchanges.length === 0) return skip('no composite receipt exchanges')
  if (comp.replayMode !== 'one_shot_transcript') return skip('not a Mode B composite receipt')
  const termId = str(comp.terminalExchangeId) ?? str(exchanges[exchanges.length - 1]!.id)
  const term = exchanges.find(x => x.id === termId)
  const key = term === undefined ? null : targetKey(term)
  if (key === null) return skip('no terminal exchange request line')
  const pre = Array.isArray(comp.preChainControlIds)
    ? new Set(comp.preChainControlIds.filter(id => typeof id === 'string'))
    : new Set(exchanges.filter(x => x.arm === 'control').map(x => str(x.id)))
  const controls = new Set(exchanges.filter(x => pre.has(str(x.id)) && targetKey(x) === key))
  if (controls.size === 0) return skip('no pre-chain control on the terminal request line')
  const { probe, control } = FRAMING[variant]
  const names = new Set(Object.keys(probe))
  return done(s, {
    ...s.input,
    exchanges: (s.input.exchanges as unknown[]).map(x =>
      !isRec(x)
        ? x
        : controls.has(x)
          ? reframe(x, control, names)
          : targetKey(x) === key
            ? reframe(x, probe, names)
            : x,
    ),
  })
}

const framePreChainControlApart =
  (v: V): Mutate =>
  s =>
    frameApart(s, v)

export const R305_V_FACTORIES: { readonly [N in R305VMutatorName]: (v: V) => Mutate } = {
  framePreChainControlApart,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 20,
  variants: R305_V_VARIANTS,
  factories: R305_V_FACTORIES,
  families: { framePreChainControlApart: 'r305_v_prechain_framing' },
} as const satisfies ParameterizedMutatorFamily<R305VMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
