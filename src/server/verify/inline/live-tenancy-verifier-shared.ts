/**
 * Shared contract + host projection helpers for the live tenancy-canary / intra-tenant RBAC verifier (layer `verify`).
 *
 * Split out of `live-tenancy-verifier.ts` (single-read file diet): verifier input/outcome types, the host persona directory,
 * attested caller-own scopes, host-recorded exchange -> kernel exchange projection, protocol decoding and receipt rows.
 * Consumed by `live-tenancy-canary-eval.ts`, `live-tenancy-rbac-eval.ts` and the `live-tenancy-verifier.ts` entrypoint.
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type {
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
  IntraTenantRbacVerdict,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type DecodedRequest,
  type ProtocolRequestInput,
} from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { RecordedRequestExchange } from '../../trace-proof-compiler.ts'
import { NON_TENANT_HEADERS } from '../compiler/trace-witness-modes.ts'
import { resolveHostRole } from './persona-role-order.ts'
import { structuredResponseField } from './xml-response-projection.ts'
import {
  extractBaselineObjectIds,
  parsePathAndQuery,
  type BaselineOwnScopeOf,
} from './live-tenancy-baseline-helpers.ts'
import type { SecondaryFkBinding } from './live-tenancy-secondary-fk-binding.ts'
import { priorRunGrantCandidates } from './live-tenancy-prior-grants.ts'
import {
  personaCredentialFingerprint,
  type DynamicPremiseEvalHook,
  type LiveDynamicDenialWitness,
} from './live-dynamic-role-premises.ts'

export type LiveTenancyOracleId = 'tenancy_canary' | 'intra_tenant_rbac_bfla'
export type LiveTenancyVerifyMode = TenancyCanaryMode
export interface VerifyChainOracleHints {
  readonly oracle?: LiveTenancyOracleId
  readonly mode?: LiveTenancyVerifyMode
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  readonly terminalExchangeId?: string
}
export type VerifyChainPreflightStage =
  | 'preflight_no_recorded_exchanges'
  | 'preflight_no_invariants'
  | 'preflight_terminal_not_succeeding'
  | 'preflight_causal_compile_failed'
  | 'preflight_control_less_verify_cap'
  | 'preflight_structural_verify_cap'
export interface VerifyChainPreflightRejectEvent {
  readonly assetId: string
  readonly failedStage: VerifyChainPreflightStage
  readonly rejectedBy: 'option7_preflight'
  readonly errorCode: string
  readonly terminalExchangeId?: string
  readonly oracleId?: LiveTenancyOracleId
}
export interface VerifyChainPreflightSink {
  onPreflightReject?: (event: VerifyChainPreflightRejectEvent) => void
}
export interface LiveTenancyVerifierInput {
  readonly oracle: LiveTenancyOracleId
  readonly mode?: LiveTenancyVerifyMode
  readonly recordedExchanges: readonly RecordedRequestExchange[]
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId?: string
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  /** Optional host-minted canary records (merged with host persona `canaryMarkers`). */
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** C11: mints scoped ONLY to the current proof plan; when set, replaces `hostMintLedger` and the victim mint is the first scoped one (no run-wide waterfall). */
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
  /** Optional host-verified intra-tenant role premises (never from LLM args); `attestedPremiseOnly` disables role-defining inference. */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly attestedPremiseOnly?: boolean
  /** Plain-data same-tenant denial witnesses (`LiveRoleDenialLedger`) for Tier-1/Tier-2 dynamic RBAC premises. */
  readonly liveDenialWitnesses?: readonly LiveDynamicDenialWitness[]
  readonly onDynamicPremiseEvaluated?: DynamicPremiseEvalHook
  readonly onRbacKernel?: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void // diagnostic KIS tap; never alters a verdict
  readonly onTenancyCanaryEvaluated?: (i: TenancyCanaryInput, v: TenancyCanaryVerdict) => void // KIS tap: confirmed AND rejected
  /** Explicit `secondary_fk_write` arms from the caller that ran the witness; required by that mode (fail closed). */
  readonly secondaryFkBinding?: SecondaryFkBinding
  /** R3 sink: an RSC page Flight props projection hit `RSC_FLIGHT_PROJECTION_BUDGETS` (fails closed, never silent). */
  readonly onRscFlightTruncated?: (counter: string) => void
  readonly priorRunExchanges?: readonly RecordedRequestExchange[] // R305-GRANT-01: run-wide, recorded before the probe
}
export interface LiveTenancyVerificationOutcome {
  readonly confirmed: boolean
  readonly oracleId: LiveTenancyOracleId
  readonly rejectedBy: string | null
  readonly reason: string
  readonly vulnClass: 'cross_tenant_data_access' | 'bfla'
  readonly operationKey: string | null
  readonly exchangeIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow
  readonly evidence: Readonly<Record<string, string | number | boolean>>
}
export interface HostPersonaIdentity {
  readonly handle: string
  readonly tenant: string | null
  readonly role: string | null
  readonly roleRank: number
  readonly canaryMarkers: readonly string[]
  readonly email: string
  readonly credentialFingerprint: string
}
const PUBLIC_TENANTS: ReadonlySet<string> = new Set([
  '',
  'anon',
  'anonymous',
  'public',
  'unresolved',
  'unknown',
  'none',
  'null',
])
export const HOST_MARKER_RE = /^(?:kovo_rb_|kovo_tc_)[A-Za-z0-9_-]{16,128}$/
export const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
export const isNamedTenant = (t: string | null | undefined): t is string => {
  const v = norm(t)
  return v.length > 0 && !PUBLIC_TENANTS.has(v)
}
export const pathOnly = (raw: string): string =>
  (raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/'
/** `{ outKey: src[srcKey] }` for every truthy string source value (verdict evidence projection). */
export const pickTruthy = (
  src: object,
  keys: Readonly<Record<string, string>>,
): Record<string, string> =>
  Object.fromEntries(
    Object.entries(keys).flatMap(([k, from]) => {
      const v = (src as Record<string, unknown>)[from]
      return typeof v === 'string' && v ? [[k, v]] : []
    }),
  )
export const safeSerialize = (v: unknown): string => {
  try {
    return typeof v === 'string' ? v : (JSON.stringify(v) ?? '')
  } catch {
    return ''
  }
}
export function buildPersonaDirectory(
  personas: ReadonlyMap<string, ResolvedPersona>,
): Map<string, HostPersonaIdentity> {
  const map = new Map<string, HostPersonaIdentity>()
  for (const [key, p] of personas) {
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege ?? null,
      tenantRef: p.tenantRef ?? null,
    })
    const rawTenant = norm(p.tenantRef) || norm(cls.tenants[0])
    const tenant = isNamedTenant(rawTenant) ? rawTenant : null
    const { role, roleRank } = resolveHostRole(p)
    const canaryMarkers = (p.canaryMarkers ?? []).map(c => c.trim()).filter(c => c.length > 0)
    const entry: HostPersonaIdentity = {
      handle: p.handle,
      tenant,
      role,
      roleRank,
      canaryMarkers,
      email: norm(p.loginConfig?.email),
      credentialFingerprint: personaCredentialFingerprint(p),
    }
    map.set(norm(key), entry).set(norm(p.handle), entry)
  }
  return map
}
export type OwnScopeOf = BaselineOwnScopeOf
type ScopeExchange = {
  readonly persona: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
}
/**
 * Attested caller-own scope per reading persona, in parity with the witness baseline pool's `ownScopeValues`: the persona's
 * vault tenant ref plus each tenant's own value of a tenant-discriminating request header (>= 2 tenants with distinct
 * values; `NON_TENANT_HEADERS` never; same rule as `discoverTenantHeaders`). The verifier has no persona ledger, so no
 * ledger-owned container ids. Feeds `isCleanEmptyQueryGet(ex, ownScope)` so planner pool and verifier harvest agree.
 */
export function buildOwnScopes(
  personas: ReadonlyMap<string, ResolvedPersona>,
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  exchanges: readonly ScopeExchange[],
): OwnScopeOf {
  const perHdr = new Map<string, Map<string, Set<string>>>(),
    byTenant = new Map<string, Set<string>>()
  for (const ex of exchanges) {
    const t = dir.get(norm(ex.persona))?.tenant
    if (!t) continue
    for (const [k, raw] of Object.entries(ex.requestHeaders ?? {})) {
      const lc = norm(k),
        v = raw.trim()
      if (!v || NON_TENANT_HEADERS.has(lc)) continue
      const tm = perHdr.get(lc) ?? perHdr.set(lc, new Map()).get(lc)!
      ;(tm.get(t) ?? tm.set(t, new Set()).get(t)!).add(v)
    }
  }
  for (const tm of perHdr.values()) {
    const uniq = [...tm.values()].filter(vs => vs.size === 1).map(vs => [...vs][0]!)
    if (tm.size < 2 || new Set(uniq).size < 2) continue
    for (const [t, vs] of tm) {
      const own = vs.size === 1 ? [...vs] : [...vs].filter(v => !uniq.includes(v))
      if (own.length === 1) (byTenant.get(t) ?? byTenant.set(t, new Set()).get(t)!).add(own[0]!)
    }
  }
  const refs = new Map<string, string>()
  for (const [k, p] of personas)
    refs.set(norm(k), p.tenantRef?.trim() ?? '').set(norm(p.handle), p.tenantRef?.trim() ?? '')
  return persona => {
    const t = dir.get(norm(persona))?.tenant,
      ref = refs.get(norm(persona))
    if (!t) return undefined
    return new Set([...(ref ? [ref] : []), ...(byTenant.get(t) ?? [])])
  }
}
export const scopeExchangesOf = (all: readonly TenancyCanaryExchange[]): ScopeExchange[] =>
  all.map(ex => ({
    persona: ex.actorPersona,
    ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
  }))
/** `buildOwnScopes` over recorded exchanges: the verifier's pre-check and the live exchange-time baseline harvest. */
export const ownScopeOfRecorded = (
  personas: ReadonlyMap<string, ResolvedPersona>,
  recorded: readonly Pick<RecordedRequestExchange, 'persona' | 'requestHeaders'>[],
): OwnScopeOf =>
  buildOwnScopes(
    personas,
    buildPersonaDirectory(personas),
    recorded.map(ex => ({
      persona: ex.persona ?? null,
      requestHeaders: ex.requestHeaders ?? null,
    })),
  )
export function toKernelExchange(
  ex: RecordedRequestExchange,
  seq: number,
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  onRsc?: (counter: string) => void,
): TenancyCanaryExchange & IntraTenantRbacExchange {
  const pKey = norm(ex.persona),
    ident = pKey && pKey !== 'anon' && pKey !== 'anonymous' ? (dir.get(pKey) ?? null) : null
  const { path, query } = parsePathAndQuery(ex.pathAndQuery),
    reqBody = ex.requestJson !== undefined ? ex.requestJson : ex.requestBody
  return {
    exchangeId: ex.exchangeId,
    seq,
    origin: ex.origin,
    method: ex.method.toUpperCase(),
    path,
    ...(query ? { query } : {}),
    ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
    ...(reqBody !== undefined ? { requestBody: reqBody } : {}),
    status: ex.status,
    ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...structuredResponseField(ex, onRsc),
    actorPersona: ident ? ident.handle : null,
    actorTenant: ident ? ident.tenant : null,
    actorRole: ident ? ident.role : null,
    ...(ident ? { credentialFingerprint: ident.credentialFingerprint } : {}),
  }
}

export const priorGrantsOf = (
  input: LiveTenancyVerifierInput,
  proof: readonly TenancyCanaryExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
) =>
  priorRunGrantCandidates(input.priorRunExchanges, proof, (ex, seq) =>
    toKernelExchange(ex, seq, dir, input.onRscFlightTruncated),
  ) // R305-GRANT-01
export const requestInputOf = (ex: TenancyCanaryExchange): ProtocolRequestInput => ({
  origin: ex.origin,
  method: ex.method,
  path: ex.path,
  ...(ex.query ? { query: ex.query } : {}),
  ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
  ...(ex.requestBody !== undefined ? { body: ex.requestBody } : {}),
})
export function decodeEx(ex: TenancyCanaryExchange): {
  req: DecodedRequest
  outcome: string
  hasData: boolean
  dataPayload: unknown
} {
  const req = decodeProtocolRequest(requestInputOf(ex))
  const res = decodeProtocolResponse(req, {
    status: ex.status,
    ...(ex.responseHeaders ? { headers: ex.responseHeaders } : {}),
    ...(typeof ex.responseBody === 'string' ? { body: ex.responseBody } : {}),
    ...(ex.responseJson !== undefined ? { json: ex.responseJson } : {}),
  })
  return {
    req,
    outcome: res.outcome,
    hasData: res.hasSubstantiveData,
    dataPayload: res.dataPayload,
  }
}

export const baselineIdsOf = (ex: TenancyCanaryExchange): string[] =>
  extractBaselineObjectIds(ex.responseJson ?? decodeEx(ex).dataPayload)

export function exchangeTextHas(
  ex: TenancyCanaryExchange,
  token: string,
  scope: 'req' | 'res' | 'any',
): boolean {
  if (!token) return false
  const reqParts = (): string[] => [
    ex.path,
    ...Object.values(ex.query ?? {}),
    ...Object.values(ex.requestHeaders ?? {}),
    safeSerialize(ex.requestBody),
  ]
  if (scope !== 'res' && reqParts().some(p => p.includes(token))) return true
  if (scope === 'req') return false
  return (
    (typeof ex.responseBody === 'string' && ex.responseBody.includes(token)) ||
    safeSerialize(ex.responseJson).includes(token)
  )
}

export function buildReceiptRow(params: {
  confirmed: boolean
  vulnClass: 'cross_tenant_data_access' | 'bfla'
  oracleId: LiveTenancyOracleId
  probe: TenancyCanaryExchange
  exchangeIds: readonly string[]
  reason: string
  observed: string
  expected: string
}): ReplayProofReceiptRow {
  const { vulnClass, reason } = params
  return {
    receipt: {
      vulnClass,
      target: {
        origin: params.probe.origin,
        method: params.probe.method,
        pathAndQuery: params.probe.path,
      },
      exchangeIds: [...new Set(params.exchangeIds.filter(Boolean))],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: reason,
    },
    verification: {
      confirmed: params.confirmed,
      vulnClass,
      rule: params.oracleId,
      reason,
      observed: params.observed,
      expected: params.expected,
    },
  }
}

/** Re-bind a mint record to its minting exchange; an exchange without a recorded `seq` leaves `mintedSeq` absent (never stale). */
export function bindMintSite(
  rec: HostCanaryMintRecord,
  ex: Pick<TenancyCanaryExchange, 'exchangeId' | 'seq'>,
): HostCanaryMintRecord {
  const { mintedSeq: _staleSeq, ...rest } = rec
  return {
    ...rest,
    mintedInExchangeId: ex.exchangeId,
    ...(ex.seq !== undefined ? { mintedSeq: ex.seq } : {}),
  }
}
