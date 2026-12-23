/**
 * R3-05 P0 clean-twin mutator Family O: an auth-sink navigation member inside a served Flight result row (pure,
 * deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-dj-zsw-c4-next-f-0191b31a4113-p0-f2e15b92cd: W1-5 narrowed Flight auth-redirect rows to
 * a bare navigation directive (the row's only substantive member), so a Server Action result row carrying a same-origin
 * login redirect beside other members read as served `success` data. A probe answered that way is ambiguous (denial or
 * data) and must never prove an auth bypass. The mutant takes a confirming composite corpus TP whose terminal exchange
 * is a 2xx Next.js Flight stream and adds one same-origin auth-page navigation member to its first non-root object row;
 * the member name is a fresh synthetic key (the classifier never reads member names). Every mutant must reject.
 *   - `root_relative`: the member is a root-relative path (`/login`).
 *   - `dot_segment`: the member is a root-relative path whose dot segments resolve to the auth page
 *     (`/account/../login`).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `replayCase` (`tp-invariance-replay.mts`). No fast-lane corpus seed has this shape, so the family runs on the real
 * kernel over the corpus composite TPs in `tests/clean-twin-flight-auth-sink-row-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { isFlightMediaType } from '../../src/server/core/http/next-flight.ts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_O_VARIANTS = {
  injectAuthSinkMemberInServedFlightRow: ['root_relative', 'dot_segment'],
} as const
export type R305OMutatorName = keyof typeof R305_O_VARIANTS
type V<N extends R305OMutatorName> = (typeof R305_O_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const MEMBER = 'kovo_o_nav'
/** Each variant's navigation target: same-origin by construction (root-relative), so no request origin is needed. */
const TARGET: { readonly [K in V<'injectAuthSinkMemberInServedFlightRow'>]: string } = {
  root_relative: '/login',
  dot_segment: '/account/../login',
}
/** Flight protocol: row `0` is the root model row (the action envelope), never a result row. */
const ROOT_ROW_ID = '0'

/** `<id>:<json object>` Flight row, else `null`. */
function objectRow(line: string): { readonly id: string; readonly value: Rec } | null {
  const at = line.indexOf(':')
  if (at <= 0) return null
  const raw = line.slice(at + 1)
  if (!raw.startsWith('{')) return null
  let value: unknown
  try {
    value = JSON.parse(raw) as unknown
  } catch {
    return null
  }
  return isRec(value) ? { id: line.slice(0, at), value } : null
}

function inject(
  s: FuzzSubject,
  variant: V<'injectAuthSinkMemberInServedFlightRow'>,
): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const comp = isRec(s.input.composite) ? s.input.composite : null
  const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges.filter(isRec) : []
  if (comp === null || exchanges.length === 0) return skip('no composite receipt exchanges')
  const termId = str(comp.terminalExchangeId) ?? str(exchanges[exchanges.length - 1]!.id)
  const term = exchanges.find(x => x.id === termId)
  if (term === undefined) return skip('no terminal exchange')
  const status = typeof term.status === 'number' ? term.status : 0
  const headers = isRec(term.responseHeaders)
    ? (term.responseHeaders as Record<string, string>)
    : {}
  const body = str(term.body)
  if (status < 200 || status >= 300 || !isFlightMediaType(headers) || body === null)
    return skip('terminal exchange is not a 2xx Flight stream')
  const lines = body.split('\n')
  const at = lines.findIndex(l => {
    const row = objectRow(l)
    return row !== null && row.id !== ROOT_ROW_ID && !Object.hasOwn(row.value, MEMBER)
  })
  if (at < 0) return skip('no non-root Flight object row')
  const row = objectRow(lines[at]!)!
  const mutatedLines = lines.map((l, i) =>
    i === at ? `${row.id}:${JSON.stringify({ ...row.value, [MEMBER]: TARGET[variant] })}` : l,
  )
  const patched = { ...term, body: mutatedLines.join('\n') }
  return done(s, {
    ...s.input,
    exchanges: (s.input.exchanges as unknown[]).map(x => (x === term ? patched : x)),
  })
}

const injectAuthSinkMemberInServedFlightRow =
  (v: V<'injectAuthSinkMemberInServedFlightRow'>): Mutate =>
  s =>
    inject(s, v)

export const R305_O_FACTORIES: { readonly [N in R305OMutatorName]: (v: V<N>) => Mutate } = {
  injectAuthSinkMemberInServedFlightRow,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 10,
  variants: R305_O_VARIANTS,
  factories: R305_O_FACTORIES,
  families: {
    injectAuthSinkMemberInServedFlightRow: 'r305_o_flight_auth_sink_row',
  },
} as const satisfies ParameterizedMutatorFamily<R305OMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
