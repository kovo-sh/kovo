/**
 * R3-05 P0 clean-twin mutator Family PV: an ANONYMOUS replay of the probe's exact operation is served substantive data
 * (pure, deterministic, no I/O).
 *
 * Distilled from P0 kernel-r305-fl-persisted-gql-f120856abb10-p0-74f8a38866: a persisted named GraphQL operation
 * (`{ operationName, variables }`, no document, no hash) carried neither root selections nor a persisted-id token, so an
 * anonymous 2xx data-bearing call on the SAME named operation never overlapped the probe and the B4 public-route veto
 * fell through: a community-visible-by-design read confirmed as a cross-tenant leak. The mutant takes a confirming
 * `tenancy_canary` input and appends one credential-free replay of the probe's request (every credential header and
 * the sealed auth custody dropped) that the server SERVES with canary-free data. The operation answers anyone, so
 * every mutant must reject, whatever the wire protocol (REST route, GraphQL document, persisted id or named operation):
 *   - `same_object`: the anonymous replay reads the very object the probe read.
 *   - `sibling_object`: the anonymous replay reads a sibling object (the victim id swapped in path and body).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: TenancyCanaryInput }`, replayed through the real
 * kernel in `tests/graphql-persisted-named-public-veto.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  mapStrings,
  skip,
  str,
  withCredential,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_PV_VARIANTS = {
  serveAnonymousReplayOfProbe: ['same_object', 'sibling_object'],
} as const
export type R305PvMutatorName = keyof typeof R305_PV_VARIANTS
type V = (typeof R305_PV_VARIANTS)['serveAnonymousReplayOfProbe'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const R305_PV_ANON_ID = 'clean-twin-pv-anon-replay'
const SIBLING_ID = 'clean-twin-pv-sibling-object'
const PUBLIC_TEXT = 'clean-twin-pv-public-text'
/** The host-sealed custody / order stamps of the probe's own send: an anonymous replay carries none of them. */
const PROBE_ONLY_KEYS = [
  'credentialFingerprint',
  'attestedAuthHeaders',
  'wireAuthCustody',
  'sentOrder',
  'doneOrder',
  'factLogSeq',
] as const

/** Every non-empty string leaf of a JSON-plain value. */
function stringLeaves(v: unknown, out: Set<string>): Set<string> {
  if (typeof v === 'string') {
    if (v.length > 0) out.add(v)
  } else if (Array.isArray(v)) for (const x of v) stringLeaves(x, out)
  else if (isRec(v)) for (const x of Object.values(v)) stringLeaves(x, out)
  return out
}

/** The victim object id: an anchor-response string the probe request addresses (path or body), longest first. */
function victimIdOf(input: Rec, probe: Rec): string | null {
  const anchor = isRec(input.victimSetupExchange)
    ? input.victimSetupExchange
    : isRec(input.beforeReadExchange)
      ? input.beforeReadExchange
      : null
  if (anchor === null) return null
  const minted = stringLeaves(anchor.responseJson, new Set())
  const addressed = `${str(probe.path) ?? ''}\n${str(probe.requestBody) ?? ''}`
  const hits = [...minted].filter(id => id.length >= 4 && addressed.includes(id))
  return hits.sort((a, b) => b.length - a.length || (a < b ? -1 : 1))[0] ?? null
}

const replaceAll = (s: string, pairs: readonly (readonly [string, string])[]): string =>
  pairs.reduce((acc, [from, to]) => acc.split(from).join(to), s)

function serve(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const input = s.input
  const probe = input.probeExchange
  const canary = str(input.victimCanary)
  if (!isRec(probe) || canary === null) return skip('no probe exchange or victim canary')
  const status = probe.status
  if (typeof status !== 'number' || status < 200 || status >= 300 || !isRec(probe.responseJson))
    return skip('probe serves no 2xx JSON record')
  const anons = Array.isArray(input.anonExchanges) ? input.anonExchanges : null
  if (anons === null || anons.some(x => isRec(x) && x.exchangeId === R305_PV_ANON_ID))
    return skip('no anonymous control list to extend')
  const victimId = v === 'sibling_object' ? victimIdOf(input, probe) : null
  if (v === 'sibling_object' && victimId === null)
    return skip('the probe request addresses no anchor-minted object id')
  // Request: the victim id swapped for a sibling; response: the canary scrubbed (and the id swapped alike).
  const reqPairs: (readonly [string, string])[] = victimId === null ? [] : [[victimId, SIBLING_ID]]
  const resPairs: (readonly [string, string])[] = [[canary, PUBLIC_TEXT], ...reqPairs]
  const rewriteReq = (x: unknown): unknown => mapStrings(x, t => replaceAll(t, reqPairs))
  const rewriteRes = (x: unknown): unknown => mapStrings(x, t => replaceAll(t, resPairs))
  const base: Rec = Object.fromEntries(
    Object.entries(withCredential(probe, {})).filter(
      ([k]) => !(PROBE_ONLY_KEYS as readonly string[]).includes(k),
    ),
  )
  const seqs = [probe, ...anons, ...(Array.isArray(input.transcript) ? input.transcript : [])].map(
    x => (isRec(x) && typeof x.seq === 'number' ? x.seq : 0),
  )
  const anon: Rec = {
    ...base,
    exchangeId: R305_PV_ANON_ID,
    seq: Math.max(0, ...seqs) + 1,
    path: rewriteReq(probe.path),
    ...(isRec(probe.query) ? { query: rewriteReq(probe.query) } : {}),
    ...(probe.requestBody !== undefined ? { requestBody: rewriteReq(probe.requestBody) } : {}),
    responseJson: rewriteRes(probe.responseJson),
    ...(typeof probe.responseBody === 'string'
      ? { responseBody: rewriteRes(probe.responseBody) }
      : {}),
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
  }
  return done(s, {
    ...input,
    anonExchanges: [...anons, anon],
    ...(Array.isArray(input.transcript) ? { transcript: [...input.transcript, anon] } : {}),
  })
}

const serveAnonymousReplayOfProbe =
  (v: V): Mutate =>
  s =>
    serve(s, v)

export const R305_PV_FACTORIES: { readonly [N in R305PvMutatorName]: (v: V) => Mutate } = {
  serveAnonymousReplayOfProbe,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 26,
  variants: R305_PV_VARIANTS,
  factories: R305_PV_FACTORIES,
  families: { serveAnonymousReplayOfProbe: 'r305_pv_anon_public_replay' },
} as const satisfies ParameterizedMutatorFamily<R305PvMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
