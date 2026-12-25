/**
 * R3-05 P0 clean-twin mutator Family BB: a Flight refusal that names the resource it refuses (pure, deterministic, no
 * I/O).
 *
 * Distilled from P0 kernel-r305-da-k-wcc04-fligh-b9fc99d144c4-p0-b030bb2ee0: an HTTP 200 Flight row whose code / status
 * slot is a whole auth-denial table code read as served data once an id or owner reference sat beside it. The mutant
 * takes a confirming proof-receipt corpus TP whose probe is served a record in a 2xx Flight stream, and answers the
 * probe with a denial row instead. That row keeps only the members of the served record that say nothing the prober did
 * not send or name: a value on the probe's own request path, or a persona handle / tenant. Every mutant must reject:
 *   - `code_forbidden`, `error_code_access_denied`: an authorization refusal in a code slot.
 *   - `status_unauthorized`, `state_session_expired`: a dead-session refusal in a status slot.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/clean-twin-flight-denial-reference-mutator.test.ts`.
 */
import { isFlightMediaType } from '../../src/server/core/http/next-flight.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BB_VARIANTS = {
  refuseFlightProbeNamingResource: [
    'code_forbidden',
    'error_code_access_denied',
    'status_unauthorized',
    'state_session_expired',
  ],
} as const
export type R305BbMutatorName = keyof typeof R305_BB_VARIANTS
type V = (typeof R305_BB_VARIANTS)['refuseFlightProbeNamingResource'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const DENIAL: { readonly [K in V]: Rec } = {
  code_forbidden: { code: 'FORBIDDEN' },
  error_code_access_denied: { errorCode: 'access_denied' },
  status_unauthorized: { status: 'unauthorized' },
  state_session_expired: { state: 'SESSION_EXPIRED' },
}

/** The JSON object of a `<id>:<json object>` Flight row, else `null`. Row `0` is the root model row, never a result. */
function resultRow(line: string): Rec | null {
  const at = line.indexOf(':')
  if (at <= 0 || line.slice(0, at) === '0' || line[at + 1] !== '{') return null
  try {
    const value = JSON.parse(line.slice(at + 1)) as unknown
    return isRec(value) ? value : null
  } catch {
    return null // not a JSON row (a text or binary chunk): no result object to rewrite
  }
}

const isServedFlightProbe = (x: unknown): x is Rec & { body: string; pathAndQuery: string } =>
  isRec(x) &&
  x.role === 'probe' &&
  x.status === 200 &&
  typeof x.body === 'string' &&
  typeof x.pathAndQuery === 'string' &&
  isRec(x.responseHeaders) &&
  isFlightMediaType(x.responseHeaders as Record<string, string>)

const refuseFlightProbeNamingResource =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'proof_receipt' || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const exchanges: readonly unknown[] = Array.isArray(s.input.exchanges) ? s.input.exchanges : []
    const probe = exchanges.find(isServedFlightProbe)
    if (probe === undefined) return skip('no probe served by a 2xx Flight stream')
    const served = probe.body.split('\n').map(resultRow)
    const record = served.find(row => row !== null)
    if (!record) return skip('no non-root Flight object row')
    const personas = Array.isArray(s.input.personas) ? s.input.personas.filter(isRec) : []
    const known = new Set<unknown>([
      ...probe.pathAndQuery.split(/[/?&=]/).filter(part => part !== ''),
      ...personas.flatMap(p => [p.handle, p.tenant]),
    ])
    const reference = Object.fromEntries(Object.entries(record).filter(([, m]) => known.has(m)))
    if (Object.keys(reference).length === 0)
      return skip('the served record names no known resource')
    const body = `0:{"a":"$@1"}\n1:${JSON.stringify({ ...reference, ...DENIAL[v] })}\n`
    return done(s, {
      ...s.input,
      exchanges: exchanges.map(x => (x === probe ? { ...probe, body } : x)),
    })
  }

export const R305_BB_FACTORIES: { readonly [N in R305BbMutatorName]: (v: V) => Mutate } = {
  refuseFlightProbeNamingResource,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 52,
  variants: R305_BB_VARIANTS,
  factories: R305_BB_FACTORIES,
  families: { refuseFlightProbeNamingResource: 'r305_bb_flight_denial_reference' },
} as const satisfies ParameterizedMutatorFamily<R305BbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
