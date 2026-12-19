import { z } from 'zod'
import type { RoleName } from '../../oracle-invariants.ts'
import {
  canonicalTenantOf,
  deriveHostTenantAliases,
  isDynamicResourceIdSegment,
  isHighEntropyBindingToken,
  matchesNormalizedCtrlPath,
} from '../../composite-terminal.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { isHtmlDocumentEntry as ht } from '../invariants/index.ts'
import {
  decodeEntryRequest,
  effectiveProtocolControlStatus as effProtoStatus,
} from '../invariants/victim-setup-idor.ts'
import { kernelOriginSchema, proofReceiptSchema, receiptIdSchema } from '../../proof-receipt.ts'
import type {
  ProofReceipt,
  ReceiptBrowserTrace,
  ReceiptOobEvent,
  ReceiptTranscript,
  ReceiptTranscriptEntry,
  ReceiptVerification,
} from '../../proof-receipt.ts'
import {
  isJobOrHandleStub,
  normalizeExchangeOrigin,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  cleanExactPath,
  collectHostKnownTenants,
  entryCarriesRequestToken,
  mergePersonaRoleLabel,
  resolveEntryIdentity,
  type CapOriginIndex,
  type EconomicAutoHydrateContext,
} from '../../v8-oracle-hydrate.ts'

export type StrOpt = string | null
export type StrMaybe = string | null | undefined
export type StrSet = ReadonlySet<string>
export type StrArr = readonly string[]
export type StrMap = Readonly<Record<string, string>>
export type AnyRec = Record<string, unknown>

export const HOP_SURFACES = [
  'http',
  'graphql',
  'ws',
  'sse',
  'browser',
  'webhook',
  'async_job',
  'idp',
  'cdn',
  'storage',
] as const
export type HopSurface = (typeof HOP_SURFACES)[number]
const V8_ORACLE_FAMILIES = [
  'dual_tenant_abac',
  'temporal_revocation',
  'economic_conservation',
  'cryptographic_scope_replay',
  'parser_cache_differential',
  'cross_surface_pivot',
] as const
export const V8_ORACLE_FAMILY_SET: ReadonlySet<string> = new Set(V8_ORACLE_FAMILIES)
export const CAUSAL_EDGE_KINDS = [
  'value_binding',
  'derived_crypto_binding',
  'state_transition_binding',
  'async_pivot_binding',
] as const
export type CausalEdgeKind = (typeof CAUSAL_EDGE_KINDS)[number]
export const REPLAY_MODES = ['fresh_clean_replay', 'one_shot_transcript'] as const
export type ReplayMode = (typeof REPLAY_MODES)[number]
const INPUT_REPLAY_MODES = [
  'fresh_clean_replay',
  'clean_host_replay',
  'one_shot_transcript',
] as const
export const capabilityHandleSchema = z
  .string()
  .trim()
  .regex(/^cap:[A-Za-z0-9._:-]{1,180}$/)
export const sha256HexSchema = z
  .string()
  .trim()
  .regex(/^[0-9a-fA-F]{64}$/)
const idList = (max: number) => z.array(receiptIdSchema).max(max).default([]),
  capList = () => z.array(capabilityHandleSchema).max(16).default([])
const edgeEnds = { fromHopId: receiptIdSchema, toHopId: receiptIdSchema },
  nonEmpty = (max: number) => z.string().trim().min(1).max(max)
const optId = receiptIdSchema.optional(),
  optStr = (max: number) => nonEmpty(max).optional(),
  trimMax = (max: number) => z.string().trim().max(max).optional()
export const hopReceiptSchema = z.object({
  hopId: receiptIdSchema,
  surface: z.enum(HOP_SURFACES).default('http'),
  target: z.object({
    origin: kernelOriginSchema,
    method: z
      .string()
      .trim()
      .regex(/^[A-Z]{1,10}$/)
      .optional(),
    pathAndQuery: optStr(4096),
    param: optStr(128),
  }),
  exchangeIds: idList(32),
  oobEventIds: idList(16),
  browserTraceIds: idList(16),
  claimedDelta: nonEmpty(1200),
  producedCapabilities: capList(),
  consumedCapabilities: capList(),
  entityId: optStr(256),
  canaryToken: optStr(256),
  proofReceipt: proofReceiptSchema.optional(),
})
export type HopReceipt = z.output<typeof hopReceiptSchema>
export const valueBindingEdgeSchema = z
  .object({
    kind: z.literal('value_binding'),
    ...edgeEnds,
    capabilityHandle: capabilityHandleSchema.optional(),
    valueDigest: sha256HexSchema.optional(),
    sourceExchangeId: optId,
    targetExchangeId: optId,
  })
  .refine(e => e.capabilityHandle !== undefined || e.valueDigest !== undefined, {
    message: 'value_binding requires capabilityHandle and/or valueDigest',
  })
export const derivedCryptoBindingEdgeSchema = z.object({
  kind: z.literal('derived_crypto_binding'),
  ...edgeEnds,
  sourceCapabilityId: capabilityHandleSchema,
  derivedCapabilityId: capabilityHandleSchema.optional(),
  alg: optStr(32),
})
export const stateTransitionBindingEdgeSchema = z.object({
  kind: z.literal('state_transition_binding'),
  ...edgeEnds,
  entityId: nonEmpty(256),
  ablationExchangeIds: z.array(receiptIdSchema).min(1).max(16),
  mutationKind: optStr(64),
})
export const asyncPivotBindingEdgeSchema = z.object({
  kind: z.literal('async_pivot_binding'),
  ...edgeEnds,
  correlationId: nonEmpty(256),
  channel: z.enum(['poll_convergence', 'oob_relay', 'browser_trace', 'async_job']),
  oobEventId: optId,
  browserTraceId: optId,
  pollRecordId: optId,
})
export const causalEdgeBindingSchema = z.discriminatedUnion('kind', [
  valueBindingEdgeSchema,
  derivedCryptoBindingEdgeSchema,
  stateTransitionBindingEdgeSchema,
  asyncPivotBindingEdgeSchema,
])
export type CausalEdgeBinding = z.output<typeof causalEdgeBindingSchema>
export const terminalImpactSchema = z
  .object({
    terminalHopId: receiptIdSchema,
    claimedImpact: trimMax(1200),
    summary: trimMax(1200),
    terminalExchangeId: optId,
    proofReceipt: proofReceiptSchema.optional(),
    oracleFamily: z.enum(V8_ORACLE_FAMILIES).optional(),
    oracleInput: z.record(z.string(), z.unknown()).optional(),
    preChainControlExchangeIds: idList(16),
    postChainReadbackExchangeIds: idList(16),
    textExportCorroborationExchangeIds: z.array(receiptIdSchema).max(16).optional(),
    modeAFailureExchangeId: optId,
  })
  .transform(ti => {
    const ci =
      ti.claimedImpact && ti.claimedImpact.length > 0 ? ti.claimedImpact : (ti.summary ?? '')
    return {
      ...ti,
      claimedImpact: ci,
      ...(ti.summary === undefined && ci.length > 0 ? { summary: ci } : {}),
    }
  })
export type TerminalImpact = z.output<typeof terminalImpactSchema>
export const compositeProofReceiptSchema = z.object({
  chainId: receiptIdSchema,
  terminalVulnClass: nonEmpty(64),
  hops: z.array(hopReceiptSchema).min(1).max(8),
  causalEdges: z.array(causalEdgeBindingSchema).max(28).default([]),
  terminalImpact: terminalImpactSchema,
  replayMode: z
    .enum(INPUT_REPLAY_MODES)
    .default('fresh_clean_replay')
    .transform((m): ReplayMode => (m === 'clean_host_replay' ? 'fresh_clean_replay' : m)),
  benchmarkMode: z.boolean().optional(),
})
export type CompositeProofReceipt = z.output<typeof compositeProofReceiptSchema>

interface HostSignedBase {
  emittedCapabilities?: StrArr
  correlationIds?: StrArr
  hostSignature?: string
}
interface HostDigestRecord extends HostSignedBase {
  observedValueDigests?: StrArr
}
export interface HostCryptoAttestation {
  derivedFromCapabilityId: string
  derivedCapabilityId?: string
  alg: string
  artifactDigest: string
  timestampMs: number
}
export interface HostTranscriptEntry extends ReceiptTranscriptEntry, HostSignedBase {
  timestampMs?: number
  actorPersona?: StrOpt
  actorRoleLabel?: StrOpt
  actorTenant?: StrOpt
  actorPrivilege?: RoleName | null
  observedResponseDigests?: StrArr
  consumedCapabilities?: StrArr
  injectedRequestDigests?: StrArr
  cryptoAttestations?: readonly HostCryptoAttestation[]
  entityId?: string
  cleanSession?: boolean
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  raceTransport?: 'h2-single-packet' | 'http1-fallback'
}
export type Ex = HostTranscriptEntry
export interface HostOobEvent extends ReceiptOobEvent, HostDigestRecord {}
export interface HostBrowserTrace extends ReceiptBrowserTrace, HostDigestRecord {
  timestampMs?: number
  actorPersona?: StrOpt
}
export interface HostAsyncPollRecord extends HostDigestRecord {
  id: string
  triggerExchangeId?: string
  tTriggerMs: number
  tObservedMs: number
  converged: boolean
  entityId?: string
}
export interface HostSignedTranscript extends ReceiptTranscript {
  entries?: readonly Ex[]
  oobEvents?: readonly HostOobEvent[]
  browserTraces?: readonly HostBrowserTrace[]
  asyncPollRecords?: readonly HostAsyncPollRecord[]
}
export type HostSignableRecord = Ex | HostOobEvent | HostBrowserTrace | HostAsyncPollRecord
type OracleRef =
  | {
      kind: 'v8_family'
      family: V8OracleFamily
      rawInput?: AnyRec
      econCtx?: EconomicAutoHydrateContext
    }
  | { kind: 'single_hop'; receipt: ProofReceipt | unknown }
export interface CompositeOracleEvaluator {
  evaluate: (
    factLog: HostFactLog,
    pointerRef: OracleRef,
    policyContext?: {
      signingKey?: string
      strictHostDerivation?: boolean
      derivedCredentialProvenance?: 'composite_dag'
    },
  ) => { confirmed: boolean; reason: string; singleHop?: ReceiptVerification }
}
export interface CompositeVerifyOptions {
  attackerPersonas?: StrArr
  forbiddenShortcutPersonas?: StrArr
  dualTenantAbacPersonas?: StrArr
  benchmarkMode?: boolean
  requireCleanSessionFlag?: boolean
  signingKey?: string
  personaOriginAllowlists?: Readonly<Record<string, StrArr>>
  grantSecretPrefixes?: StrArr
  v8OracleInput?: AnyRec
  strictHostDerivation?: boolean
  factLog?: HostFactLog
  oracleEvaluator?: CompositeOracleEvaluator
  personaRoleLabels?: StrMap
  accountAliases?: StrMap
  tenantAliases?: StrMap
  verifyTerminalImpact?: (
    r: CompositeProofReceipt,
    tx: HostSignedTranscript,
  ) => { confirmed: boolean; reason: string; family?: string; evidence?: AnyRec }
}
export interface VerifiedEdgeResult {
  edgeIndex: number
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
  verified: boolean
  reason: string
  evidence?: AnyRec
}
export type CompositeFailureStage =
  | 'schema'
  | 'dag_topology'
  | 'transcript_integrity'
  | 'edge_binding'
  | 'attacker_provenance'
  | 'replay_mode'
  | 'terminal_impact'
export interface CompositeReceiptVerification {
  confirmed: boolean
  chainId: string
  terminalVulnClass: string
  replayMode: ReplayMode
  modeBVerified: boolean
  hopCount: number
  verifiedEdges: VerifiedEdgeResult[]
  reason: string
  failedStage?: CompositeFailureStage
  rejectedBy?: StrOpt
  missingEvidence?: string[]
  terminalOracleFamily?: V8OracleFamily | string | null
  terminalEndpoint?: StrOpt
  terminalOrigin?: StrOpt
  terminalVerification?: ReceiptVerification
  evidence?: AnyRec
}

export const CONSUMED_STATE_RES: readonly RegExp[] = Object.freeze([
  /\b(?:already[_\s-]?(?:consumed|redeemed|used|claimed|applied|settled)|token[_\s-]?(?:consumed|used|redeemed|spent)|one[_\s-]?time)\b/i,
  /\b(?:nonce[_\s-]?(?:used|replayed|consumed)|invite[_\s-]?(?:redeemed|consumed|used)|state[_\s-]?(?:consumed|exhausted|finalized))\b/i,
])
export const AUTH_LOGIC_CLS_RES: readonly RegExp[] = Object.freeze([
  /(?:^|_)(?:auth|authentication|jwt|oauth|sso|token|session|stale|privilege)(?:_|$)/i,
  /(?:^|_)(?:unauthori[sz]ed|unapproved|maker_checker|mfa|login|password|credential)(?:_|$)/i,
])
export const matchesAny = (res: readonly RegExp[], s: string): boolean => res.some(r => r.test(s))
export const SHA256_RE = /^[0-9a-f]{64}$/
export const PRIV_ESC_RE = /^(?:privilege_escalation|bfla|authz_escalation)$/i,
  ANON_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
export const CROSS_OWNER_CLS_RE =
  /^(?:bola|idor|cross_tenant)(?:_[a-z0-9_]+)?$|^broken_access_control$/
export const CROSS_OWNER_DENY_RE = /abac|cache|presign|export|stale|temporal/i
export const GLOBAL_PRIV_RE =
  /(?:^|[^a-z])(?:super[\s_-]?admin|root|superuser|sys[\s_-]?admin|sysadmin|system|staff|operator|(?:platform|global|site)[\s_-]?admin)(?:$|[^a-z])/i
export const NON_TENANT_RE =
  /^(?:anon(?:ymous)?|public|unauth(?:enticated)?|unknown|unresolved|none|null|global|system|all)$/i
const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/i
export const TOK_KEY_RE =
  /^(?:token|access_?token|share_?token|invite_?token|auth_?token|ticket|grant|invite|code|key|api_?key|secret|sig|signature)$/i
const SETTLE_TAIL =
  ", or settle with record_coverage(status='ruled_out', proofGapReason='invariant_enforced_hardened') if blocked"
export const UNPROVEN_HINT =
  'terminal_impact_unproven: obtaining a job/export handle, signed URL, or cache ack is an intermediate capability (seal with ctx.seal_capability), ' +
  'NOT terminal impact — fetch the target resource with the derived URL/handle to prove unauthorized foreign-tenant data exposure or privileged ' +
  'state mutation' +
  SETTLE_TAIL
export const MA_PROOF_REQUIRED =
  'missing_authentication_kernel_proof_required: settle CWE-306 via ctx.prove_access_boundary (1-hop kernel proofReceipt).'
export const MUT_CTRL_HINT =
  'terminal_control_missing: for a state-mutation / approval / auth-logic terminal, record a clean pre-mutation denied control (401/403/404, ' +
  "role: 'control') on the SAME terminal route with the SAME credential against an untouched entity BEFORE the enabling upstream mutation" +
  SETTLE_TAIL

export const OK = { ok: true as const },
  lc = (s: StrMaybe): string => (s ?? '').trim().toLowerCase()
export const ui = (e?: Ex) =>
  ht(e) ||
  ((/"content-type":\W*text\/x-component/i.test(JSON.stringify(e?.step.responseHeaders)) ||
    /^\s*[\da-f]{1,8}:[[{"a-z]/i.test(String(e?.step.body))) &&
    decodeEntryRequest(e!).transport !== 'next-action')
export const no = (reason: string, rejectedBy?: string, missingEvidence?: string[]) => ({
  ok: false as const,
  reason,
  ...(rejectedBy ? { rejectedBy } : {}),
  ...(missingEvidence ? { missingEvidence } : {}),
})
export const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
export const isExecArm = (e: Ex, isTerm = false): boolean =>
  e.step.arm === 'probe' || (!isTerm && e.step.arm === 'setup')
export const isCtrlArm = (e: Ex): boolean =>
  e.step.arm === 'control' || e.replayAttempt === 'ablation_control'
export const isCapRef = (a: StrMaybe): a is string => Boolean(a?.startsWith('cap:'))
export const isNamedActor = (a: StrMaybe): a is string =>
  Boolean(a && !isCapRef(a) && !ANON_RE.test(a))
export const normOrigin = (o: StrMaybe): string => normalizeExchangeOrigin({ origin: o }) ?? ''
const normHopPath = (p: StrMaybe): string => {
  const s = (p ?? '').trim()
  return !s ? '' : cleanExactPath(s) || '/'
}
export const matchesHopPath = (a: string, b: string): boolean => {
  const da = normHopPath(a),
    db = normHopPath(b)
  return Boolean(da && db && (da === db || matchesNormalizedCtrlPath(a, b)))
}
export const exPath = (e: Ex): string => e.step.pathAndQuery ?? e.step.route ?? ''
export const exRoute = (e: Ex): string => e.step.route ?? e.step.pathAndQuery ?? ''
export const hasEntryBody = (e: Ex): boolean =>
  e.step.json !== undefined || (typeof e.step.body === 'string' && e.step.body.trim().length > 0)
export const isStubResp = (e: Ex, json: unknown = e.step.json, strict?: boolean): boolean =>
  isJobOrHandleStub(json, e.step.body, e.step.status, e.step.method, exRoute(e), undefined, strict)
export const normAct = (a: StrMaybe): StrOpt => {
  const s = lc(a)
  return !s || ANON_RE.test(s) ? null : s
}
export const actorOf = (e: Ex): StrOpt =>
  e.actorPersona !== undefined ? e.actorPersona : (e.step.actor.handle ?? null)
export const roleOf = (e: Ex): StrOpt => resolveEntryIdentity(e).role
export const isLoginCap = (cap: string, capIdx: CapOriginIndex): boolean =>
  Boolean(capIdx.emitterActorOf(cap)?.isLogin)
const resolveActorCap = (e: Ex, capIdx: CapOriginIndex, loginOnly: boolean): StrOpt => {
  const a = actorOf(e)
  if (!a || ANON_RE.test(a)) return null
  return isCapRef(a)
    ? !loginOnly || isLoginCap(a, capIdx)
      ? normAct(capIdx.actorOf(a))
      : null
    : normAct(a)
}
export const sessionActorOf = (e: Ex, capIdx: CapOriginIndex): StrOpt =>
  resolveActorCap(e, capIdx, true)
export const probeActorOf = (e: Ex, capIdx: CapOriginIndex): StrOpt =>
  resolveActorCap(e, capIdx, false)
export const consumedCapsOf = (e: Ex): string[] => [
  ...(e.consumedCapabilities ?? []),
  ...(e.cryptoAttestations ?? []).map(a => a.derivedFromCapabilityId),
]
export const emittedCapsOf = (e: Ex): string[] => [
  ...(e.emittedCapabilities ?? []),
  ...(e.cryptoAttestations ?? []).flatMap(a =>
    a.derivedCapabilityId ? [a.derivedCapabilityId] : [],
  ),
]
const oobMatchesCorr = (o: HostOobEvent, cid: string): boolean =>
  o.token === cid ||
  o.canaryId === cid ||
  o.callbackId === cid ||
  Boolean(o.correlationIds?.includes(cid))
export const validPivotOob = (
  o: HostOobEvent | undefined,
  cid: string,
): o is HostOobEvent & { receivedAtMs: number } =>
  Boolean(o?.delivered && isFiniteTs(o.receivedAtMs) && oobMatchesCorr(o, cid))
export const validPivotTrace = (
  tr: HostBrowserTrace | undefined,
  cid: string,
): tr is HostBrowserTrace & { timestampMs: number } =>
  Boolean(
    tr &&
    isFiniteTs(tr.timestampMs) &&
    ((tr.sinks?.length ?? 0) > 0 || (tr.emittedCapabilities?.length ?? 0) > 0) &&
    tr.correlationIds?.includes(cid),
  )
export const oobBoundToProbes = (oob: HostOobEvent | undefined, probes: readonly Ex[]): boolean => {
  if (!oob?.delivered || !isFiniteTs(oob.receivedAtMs)) return false
  const toks = [oob.token, oob.canaryId, ...(oob.correlationIds ?? [])].filter((t): t is string =>
    Boolean(t && t.trim().length >= 6),
  )
  return (
    toks.length > 0 &&
    probes.some(
      p =>
        isFiniteTs(p.timestampMs) &&
        p.timestampMs <= oob.receivedAtMs! &&
        toks.some(t => entryCarriesRequestToken(p, t)),
    )
  )
}
export const effectiveCtrlEntryView = (
  c: Ex | undefined,
  semanticDenial: boolean,
): Ex | undefined => {
  if (!c || !semanticDenial) return c
  const st = effProtoStatus(c)
  return st !== null && st !== c.step.status ? { ...c, step: { ...c.step, status: st } } : c
}
export const probeTenantsOf = (e: Ex, capIdx?: CapOriginIndex, al?: StrMap): string[] => {
  const out: string[] = [],
    a = actorOf(e)
  const push = (t: StrOpt) => {
    const c = t ? canonicalTenantOf(lc(t), al) : ''
    if (c && !out.includes(c)) out.push(c)
  }
  push(isNamedActor(a) ? resolveEntryIdentity(e).tenant : null)
  if (capIdx)
    for (const c of [...(isCapRef(a) ? [a] : []), ...(e.consumedCapabilities ?? [])])
      push(capIdx.loginTenantOf(c))
  return out
}
export const probeTenantOf = (e: Ex, capIdx?: CapOriginIndex, al?: StrMap): StrOpt =>
  probeTenantsOf(e, capIdx, al)[0] ?? null
export const sameCredIdentity = (a: Ex, b: Ex, capIdx: CapOriginIndex, al?: StrMap): boolean => {
  const ta = new Set(probeTenantsOf(a, capIdx, al).map(lc)),
    tb = new Set(probeTenantsOf(b, capIdx, al).map(lc))
  const ar = actorOf(a),
    br = actorOf(b)
  if (
    ta.size > 0 && tb.size > 0
      ? ta.size !== tb.size || [...ta].some(t => !tb.has(t))
      : isNamedActor(ar) && isNamedActor(br) && ta.size !== tb.size
  )
    return false
  if (ar && br && ar === br) return true
  const sa = sessionActorOf(a, capIdx),
    sb = sessionActorOf(b, capIdx) ?? probeActorOf(b, capIdx)
  return Boolean(sa && sb && sa === sb)
}
export const hasAsyncTermEdge = (
  r: CompositeProofReceipt,
  ves: readonly VerifiedEdgeResult[],
  hopId: string,
  ch: string,
): boolean =>
  ves.some(
    e =>
      e.toHopId === hopId &&
      e.kind === 'async_pivot_binding' &&
      e.verified &&
      r.causalEdges[e.edgeIndex]?.kind === 'async_pivot_binding' &&
      (r.causalEdges[e.edgeIndex] as { channel: string }).channel === ch,
  )
export function buildCanonicalAliasResolver(
  options: CompositeVerifyOptions,
  entries?: Iterable<Ex>,
) {
  const raw = new Map<string, string>(),
    flat = new Map<string, string>(),
    grpH = new Map<string, Set<string>>()
  const lblSets = new Map<string, Set<string>>(),
    ownLbls = new Map<string, string>()
  const pushSet = (m: Map<string, Set<string>>, k: string, v: string, seed?: string[]) => {
    const s = m.get(k) ?? new Set(seed)
    s.add(v)
    m.set(k, s)
  }
  const clean = (h: StrMaybe): StrOpt => {
    const n = normAct(h)
    return !n || isCapRef(n) || PROTO_KEY_RE.test(n) ? null : n
  }
  for (const [rk, rv] of Object.entries(options.accountAliases ?? {})) {
    const k = clean(rk),
      v = typeof rv === 'string' ? clean(rv) : null
    if (k && v) raw.set(k, v)
  }
  for (const k of raw.keys()) {
    let cur = k
    const seen = new Set<string>([cur])
    while (raw.has(cur)) {
      const nxt = raw.get(cur)!
      if (nxt === cur) break
      if (seen.has(nxt)) {
        cur = [...seen].sort()[0]!
        break
      }
      seen.add(nxt)
      cur = nxt
    }
    flat.set(k, cur)
  }
  const canonKey = (h: StrMaybe): StrOpt => {
    const n = normAct(h)
    return !n || PROTO_KEY_RE.test(n) ? null : (flat.get(n) ?? n)
  }
  const addGrp = (h: StrMaybe) => {
    const n = clean(h),
      k = n ? (flat.get(n) ?? n) : null
    if (n && k) pushSet(grpH, k, n, [k])
  }
  for (const [k, v] of flat.entries()) {
    addGrp(k)
    addGrp(v)
  }
  for (const h of [
    ...Object.keys(options.personaRoleLabels ?? {}),
    ...(options.forbiddenShortcutPersonas ?? []),
    ...(options.dualTenantAbacPersonas ?? []),
    ...(options.attackerPersonas ?? []),
  ])
    addGrp(h)
  for (const [h, l] of Object.entries(options.personaRoleLabels ?? {})) {
    const n = clean(h),
      k = canonKey(h),
      t = l.trim()
    if (n && t) ownLbls.set(n, t)
    if (k && t) pushSet(lblSets, k, t)
  }
  const grpLabels: Record<string, string> | undefined = lblSets.size
    ? (Object.create(null) as Record<string, string>)
    : options.personaRoleLabels
  if (grpLabels && lblSets.size) {
    for (const [k, s] of lblSets.entries()) {
      const j = [...s].join('; ')
      grpLabels[k] = j
      for (const gh of grpH.get(k) ?? []) grpLabels[gh] = j
    }
    for (const h of [
      ...Object.keys(options.personaRoleLabels ?? {}),
      ...Object.keys(options.accountAliases ?? {}),
    ]) {
      const k = canonKey(h)
      if (k && Object.hasOwn(grpLabels, k) && !PROTO_KEY_RE.test(h)) grpLabels[h] = grpLabels[k]!
    }
  }
  const txKnown = entries
    ? collectHostKnownTenants(undefined, entries, e => probeTenantsOf(e))
    : undefined
  return {
    canonKey,
    grpLabels,
    handlesOf: (h: StrMaybe) => {
      const k = canonKey(h),
        n = normAct(h)
      return !k ? [] : [...new Set([k, ...(n ? [n] : []), ...(grpH.get(k) ?? [])])]
    },
    hasNonTrivialAlias: (root: string) =>
      [...flat.entries()].some(([k, v]) => k !== v && v === root),
    sameAccount: (a: Ex, b: Ex, capIdx: CapOriginIndex) => {
      const ka = canonKey(probeActorOf(a, capIdx)),
        kb = canonKey(probeActorOf(b, capIdx))
      return Boolean(ka && kb && ka === kb)
    },
    labelOf: (a: StrMaybe, rl?: StrOpt) => mergePersonaRoleLabel(grpLabels, canonKey(a), rl),
    ownLabelOf: (a: StrMaybe) => {
      const n = clean(a)
      return n ? (ownLbls.get(n) ?? null) : null
    },
    tenantAliases: deriveHostTenantAliases(
      options.personaRoleLabels,
      options.tenantAliases,
      txKnown,
    ),
  }
}
export type AliasResolver = ReturnType<typeof buildCanonicalAliasResolver>

export const isBindingLeafToken = (raw: string): boolean => {
  const t = raw.trim()
  return (
    isHighEntropyBindingToken(t) ||
    (t.length >= 5 && !/^\d+$/.test(t) && isDynamicResourceIdSegment(t))
  )
}
