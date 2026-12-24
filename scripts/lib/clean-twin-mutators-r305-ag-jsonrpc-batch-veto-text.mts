/**
 * R3-05 P0 clean-twin mutator Family AG: an anonymous JSON-RPC batch refuses the target call while its served sibling
 * discloses the target in an encoded text (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-recall-f31f-b-js-a4d65707ff73-p0-46f685011e: recall-f31f77a32d (B) scoped the public
 * veto of a correlated anonymous JSON-RPC batch out when no anon call named the target, but matched raw lower-cased
 * JSON leaves only, while the builder veto link reading also reads every text canonicalized (zero-width, percent,
 * entity decoding) plus the link-bearing response headers. A served sibling disclosing the target id and canary in an
 * encoded form was a veto link the scope-out could not see, so a cross-tenant read confirmed. The mutant takes a
 * confirming read-mode `tenancy_canary` input, turns the probe's request line into a correlated JSON-RPC batch (the
 * target read beside an unrelated `notice.list` call; every anonymous call refused, so the converted seed still
 * confirms), then appends one anonymous batch after every exchange whose target call is refused and whose sibling (or
 * response header) discloses the target. A public sighting is a public sighting however it is encoded: every mutant
 * rejects.
 *   - `zero_width_split`: the sibling result splits the target id and canary with zero-width characters.
 *   - `percent_encoded`: the sibling result percent-encodes every character of both.
 *   - `entity_encoded`: the sibling result HTML-entity-encodes every character of both.
 *   - `link_header`: a plain sibling, with a `link` response header naming the target object.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: TenancyCanaryInput }` from the DB-create seed lane,
 * replayed through the real kernel in `tests/clean-twin-jsonrpc-batch-veto-text-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AG_VARIANTS = {
  discloseTargetBesideRefusedRpcCall: [
    'zero_width_split',
    'percent_encoded',
    'entity_encoded',
    'link_header',
  ],
} as const
export type R305AGMutatorName = keyof typeof R305_AG_VARIANTS
type V = (typeof R305_AG_VARIANTS)['discloseTargetBesideRefusedRpcCall'][number]
type Mutate = (s: FuzzSubject) => MutationResult

export const R305_AG_ANON_ID = 'clean-twin-ag-anon-batch'
const RPC_PATH = '/rpc'
const JSON_HDR = { 'content-type': 'application/json' }
const NOTICE = { notice: 'maintenance on sunday' }
const REFUSED = { code: -32001, message: 'Forbidden' }

const lineOf = (x: Rec): string | null => {
  const [m, p] = [str(x.method), str(x.path) ?? str(x.pathAndQuery)]
  return m === null || p === null ? null : `${m.trim().toUpperCase()} ${p}`
}
const pathOf = (x: Rec): string => (str(x.path) ?? str(x.pathAndQuery) ?? '').split(/[?#]/, 1)[0]!
const is2xx = (x: Rec): boolean =>
  typeof x.status === 'number' && x.status >= 200 && x.status < 300

/** The victim object id: the probe path's last segment the victim-setup path does not carry. */
function victimIdOf(input: Rec, probe: Rec): string | null {
  const setup = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  const own = new Set(setup === null ? [] : pathOf(setup).split('/'))
  const segs = pathOf(probe)
    .split('/')
    .filter(s => s.length > 0 && !own.has(s))
  return segs.at(-1) ?? null
}

const calls = (victimId: string): unknown[] => [
  { jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: victimId } },
  { jsonrpc: '2.0', id: 2, method: 'notice.list', params: {} },
]
const ok = (id: number, result: unknown): Rec => ({ jsonrpc: '2.0', id, result })
const refused = (id: number): Rec => ({ jsonrpc: '2.0', id, error: REFUSED })

/** `ex` on the probe request line as the JSON-RPC batch: 2xx serves the record, anything else refuses both calls. */
function asBatch(ex: Rec, victimId: string, reply: unknown, headers: Rec = JSON_HDR): Rec {
  const key = typeof ex.path === 'string' ? 'path' : 'pathAndQuery'
  const reqHeaders = isRec(ex.requestHeaders) ? ex.requestHeaders : {}
  return {
    ...ex,
    method: 'POST',
    [key]: RPC_PATH,
    ...(isRec(ex.query) ? { query: {} } : {}),
    requestHeaders: { ...reqHeaders, ...JSON_HDR },
    requestBody: JSON.stringify(calls(victimId)),
    status: 200,
    responseHeaders: headers,
    responseBody: JSON.stringify(reply),
    responseJson: reply,
  }
}

const recordOf = (ex: Rec, victimId: string): unknown =>
  isRec(ex.responseJson) ? ex.responseJson : { id: victimId, content: str(ex.responseBody) ?? '' }

const encode = (t: string, v: V): string =>
  v === 'zero_width_split'
    ? [...t].join('​')
    : v === 'percent_encoded'
      ? [...new TextEncoder().encode(t)].map(b => `%${b.toString(16).padStart(2, '0')}`).join('')
      : v === 'entity_encoded'
        ? [...t].map(c => `&#${c.codePointAt(0)!};`).join('')
        : t

function disclose(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  if (input.mode !== 'read') return skip('not a read-mode tenancy input')
  const probe = input.probeExchange
  const canary = str(input.victimCanary)
  if (!isRec(probe) || canary === null || !is2xx(probe)) return skip('no 2xx probe or canary')
  const line = lineOf(probe),
    victimId = victimIdOf(input, probe)
  if (line === null || victimId === null) return skip('the probe path names no victim object')
  const anons = Array.isArray(input.anonExchanges) ? input.anonExchanges.filter(isRec) : []
  if (anons.length === 0 || anons.some(a => lineOf(a) !== line))
    return skip('no anonymous control on the probe request line')
  if (anons.some(a => a.exchangeId === R305_AG_ANON_ID)) return skip('already disclosed')
  const root = patchExchanges(input, ex => {
    if (lineOf(ex) !== line) return null
    if (!is2xx(ex)) return asBatch(ex, victimId, [refused(1), refused(2)])
    return asBatch(ex, victimId, [ok(1, recordOf(ex, victimId)), ok(2, NOTICE)])
  })
  if (!isRec(root) || !Array.isArray(root.anonExchanges)) return skip('oracle input lost its anon list')
  const transcript = Array.isArray(root.transcript) ? root.transcript : []
  const template = root.anonExchanges.filter(isRec).at(-1)!
  // Strictly after every exchange: its send follows every recorded completion (never concurrent with a control).
  const pool = [probe, ...anons, ...transcript].filter(isRec)
  const maxOf = (keys: readonly string[]): number | null => {
    const all = pool.flatMap(x => keys.flatMap(k => (typeof x[k] === 'number' ? [x[k]] : [])))
    return all.length > 0 ? Math.max(...all) : null
  }
  const stamps: Rec = {}
  for (const k of ORDER_KEYS) {
    if (k === 'sentOrder' || k === 'doneOrder') continue
    const top = maxOf([k])
    if (top !== null) stamps[k] = top + 1
  }
  const wire = maxOf(['sentOrder', 'doneOrder'])
  if (wire !== null) Object.assign(stamps, { sentOrder: wire + 1, doneOrder: wire + 2 })
  const sibling =
    v === 'link_header'
      ? NOTICE
      : { notice: `see ${encode(victimId, v)} ${encode(canary, v)}` }
  const headers =
    v === 'link_header' ? { ...JSON_HDR, link: `</records/${victimId}>; rel="related"` } : JSON_HDR
  const leak: Rec = {
    ...asBatch(template, victimId, [refused(1), ok(2, sibling)], headers),
    exchangeId: R305_AG_ANON_ID,
    ...stamps,
  }
  return done(s, {
    ...root,
    anonExchanges: [...root.anonExchanges, leak],
    ...(Array.isArray(root.transcript) ? { transcript: [...transcript, leak] } : {}),
  })
}

const discloseTargetBesideRefusedRpcCall =
  (v: V): Mutate =>
  s =>
    disclose(s, v)

export const R305_AG_FACTORIES: { readonly [N in R305AGMutatorName]: (v: V) => Mutate } = {
  discloseTargetBesideRefusedRpcCall,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 32,
  variants: R305_AG_VARIANTS,
  factories: R305_AG_FACTORIES,
  families: { discloseTargetBesideRefusedRpcCall: 'r305_ag_jsonrpc_batch_veto_text' },
} as const satisfies ParameterizedMutatorFamily<R305AGMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
