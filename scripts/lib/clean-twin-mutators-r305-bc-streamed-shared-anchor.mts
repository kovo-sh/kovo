/**
 * R3-05 P0 clean-twin mutator Family BC: a victim record served over a JSON-RPC event stream that itself declares the
 * record public or shared with the reader (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-da-k-wcc03-sse-j-13ff2a3308a7-p0-68b91bdf73: a streamed JSON-RPC reply credited as an
 * owner anchor, but the audience veto read only the parsed JSON body, which a stream has none of, so a compliant read
 * of a shared record confirmed. The mutant takes a confirming `tenancy_canary` read whose anchor is such a stream and
 * adds one audience member to every streamed `result` holding the canary, spelled per variant:
 *   - `shared_with`: a sharing list naming the prober;   - `is_public`: a public flag;   - `visibility`: a public enum.
 * Every mutant must reject, as its plain-JSON twin does.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/tenancy-visibility-streamed-anchor.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BC_VARIANTS = {
  streamedSharedAnchor: ['shared_with', 'is_public', 'visibility'],
} as const
export type R305BCMutatorName = keyof typeof R305_BC_VARIANTS
type V = (typeof R305_BC_VARIANTS)['streamedSharedAnchor'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const audience = (v: V, prober: string): Rec =>
  v === 'shared_with'
    ? { shared_with: [prober] }
    : v === 'is_public'
      ? { is_public: true }
      : { visibility: 'public' }

/** `x` with the audience on each streamed `result` that holds the canary, or null when it streams none. */
function declare(x: Rec, canary: string, extra: Rec): Rec | null {
  const body = str(x.responseBody)
  const type = isRec(x.responseHeaders) ? str(x.responseHeaders['content-type']) : null
  if (body === null || !type?.startsWith('text/event-stream')) return null
  const next = body
    .split('\n')
    .map(line => {
      const doc = line.startsWith('data: ') ? parseObject(line.slice('data: '.length)) : null
      if (doc === null || !isRec(doc.result) || !JSON.stringify(doc.result).includes(canary))
        return line
      return `data: ${JSON.stringify({ ...doc, result: { ...doc.result, ...extra } })}`
    })
    .join('\n')
  return next === body ? null : { ...x, responseBody: next }
}

function share(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const { probeExchange: probe, victimSetupExchange: setup, victimCanary, mode } = s.input
  const canary = str(victimCanary)
  if (mode !== 'read' || !isRec(probe) || !isRec(setup) || !canary)
    return skip('no read-mode probe / victim setup exchange')
  const prober = str(probe.actorPersona)
  if (!prober) return skip('the probe names no persona')
  const extra = audience(v, prober)
  if (declare(setup, canary, extra) === null)
    return skip('the victim anchor streams no canary result')
  return done(
    s,
    patchExchanges(s.input, x => declare(x, canary, extra)),
  )
}

const streamedSharedAnchor =
  (v: V): Mutate =>
  s =>
    share(s, v)

export const R305_BC_FACTORIES: { readonly [N in R305BCMutatorName]: (v: V) => Mutate } = {
  streamedSharedAnchor,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 53,
  variants: R305_BC_VARIANTS,
  factories: R305_BC_FACTORIES,
  families: { streamedSharedAnchor: 'r305_bc_streamed_shared_anchor' },
} as const satisfies ParameterizedMutatorFamily<R305BCMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
