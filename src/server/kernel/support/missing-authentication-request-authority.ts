/**
 * Request-authority and sealed-order fact helpers (pure, sync) shared by the CWE-306 `unauthenticated_private_canary`
 * arm (`oracles/missing-authentication-unauth-read.ts`, `oracles/missing-authentication-unauth-tokens.ts`) and the
 * same-tenant peer-isolation controls (`oracles/tenancy-peer-unauth.ts`); moved verbatim out of `tenancy-peer-unauth.ts`.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { sealFactTranscript } from './tenancy-wire-primitives.ts'
import { normStr } from './tenant-identity.ts'

type Ex = TenancyCanaryExchange
/** Concrete object path (query / fragment and trailing slashes dropped) */
export const objPath = (x: FactExchange): string =>
  (x.pathAndQuery.split(/[?#]/, 1)[0] ?? '').replace(/\/+$/, '')
/** The anonymous-refusal reading a `401` / `403` auth denial satisfies (`isAnonReplayRefused`). */
export const AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })
/** `ex`'s fact in `graph` (by its oracle fact id). */
export const factOf = (graph: EvidenceFactGraph, ex: Ex): FactExchange | undefined =>
  graph.exchangesById.get(oracleFactId(ex))
/** C60: one sealed legacy host-window view of the distinct facts `fs` (`null` when the seal refuses them). */
export const sealFacts = (fs: readonly (FactExchange | undefined)[]): EvidenceView | null =>
  sealFactTranscript([
    ...new Map(fs.flatMap(f => (f ? [[f.exchangeId, f] as const] : []))).values(),
  ])
/** `f`'s attested ref in the sealed view `v` (`null`: unsealed, or the seal refused it). */
export const refIn = (v: EvidenceView | null, f: FactExchange): AttestedExchangeRef | null => {
  const r = v?.ref(f.exchangeId)
  return !r || 'kind' in r ? null : r
}
type Rec = Record<string, unknown>
/** A plain (non-array) JSON object record. */
export const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)
/** Lower-cased, trimmed raw request header values of `ex` named `name`, comma-joined (`''`: none). */
export const rawHdr = (ex: Ex, name: string): string =>
  Object.entries(ex.requestHeaders ?? {})
    .filter(([k]) => k.trim().toLowerCase() === name)
    .map(([, v]) => String(v).trim().toLowerCase())
    .join(',')
/**
 * QA 9f2b16c94 n10 review: request authority = origin + effective Host (raw header, else the origin's host). An explicit
 * Host routes a same-origin request to another virtual host, whose blanket 401 says nothing about this object.
 */
export const authorityOf = (f: FactExchange, rawHost = ''): string =>
  `${normStr(f.origin)} ${rawHost || normStr(f.requestHeaders['host']) || normStr(URL.parse(f.origin)?.host)}`
/** Any host `evidenceInvalid` tag (including unknown untyped values) voids positive credit. */
export const isStale = (ex: Ex): boolean =>
  ex.evidenceInvalid !== undefined && ex.evidenceInvalid !== null
