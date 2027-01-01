import type { RoleName } from '../../oracle-invariants.ts'
import {
  canonicalTenantOf,
  deriveHostTenantAliases,
  isDynamicResourceIdSegment,
  isHighEntropyBindingToken,
  matchesNormalizedCtrlPath,
} from '../../composite-terminal.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import type { SessionCustodyCarrier } from '../../core/ports/session-custody-port.ts'
import { isHtmlDocumentEntry as ht } from '../invariants/index.ts'
import {
  decodeEntryRequest,
  effectiveProtocolControlStatus as effProtoStatus,
} from '../support/protocol-entry-codec.ts'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'
import type { ProofReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { ReceiptTranscript, ReceiptTranscriptEntry } from '../../proof-receipt.ts'
import { normalizeExchangeOrigin } from '../support/origin-and-body-primitives.ts'
import { isJobOrHandleStub, type V8OracleFamily } from '../../v8-oracle-families.ts'
import {
  cleanExactPath,
  collectHostKnownTenants,
  entryCarriesRequestToken,
  mergePersonaRoleLabel,
  resolveEntryIdentity,
  type CapOriginIndex,
  type EconomicAutoHydrateContext,
} from '../../v8-oracle-hydrate.ts'
import type {
  HostSignedBase,
  HostCryptoAttestation,
  HostOobEvent,
  HostBrowserTrace,
  HostAsyncPollRecord,
  VerifiedEdgeResult,
} from '../../core/receipts/receipt-records.ts'
import {
  V8_ORACLE_FAMILIES,
  type CompositeProofReceipt,
} from '../../core/receipts/receipt-schemas.ts'
export type {
  HostCryptoAttestation,
  HostOobEvent,
  HostBrowserTrace,
  HostAsyncPollRecord,
  VerifiedEdgeResult,
  CompositeFailureStage,
  CompositeReceiptVerification,
} from '../../core/receipts/receipt-records.ts'
export {
  HOP_SURFACES,
  type HopSurface,
  type CausalEdgeKind,
  type ReplayMode,
  capabilityHandleSchema,
  sha256HexSchema,
  hopReceiptSchema,
  type HopReceipt,
  valueBindingEdgeSchema,
  derivedCryptoBindingEdgeSchema,
  stateTransitionBindingEdgeSchema,
  asyncPivotBindingEdgeSchema,
  causalEdgeBindingSchema,
  type CausalEdgeBinding,
  terminalImpactSchema,
  type TerminalImpact,
  compositeProofReceiptSchema,
  type CompositeProofReceipt,
} from '../../core/receipts/receipt-schemas.ts'

export type StrOpt = string | null
export type StrMaybe = string | null | undefined
export type StrSet = ReadonlySet<string>
export type StrArr = readonly string[]
export type StrMap = Readonly<Record<string, string>>
export type AnyRec = Record<string, unknown>
export const V8_ORACLE_FAMILY_SET: ReadonlySet<string> = new Set(V8_ORACLE_FAMILIES)
export interface HostTranscriptEntry
  extends ReceiptTranscriptEntry, HostSignedBase, SessionCustodyCarrier {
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
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
  raceTransport?: 'h2-single-packet' | 'http1-fallback'
}
export type Ex = HostTranscriptEntry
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
export const UNPROVEN_HINT =
  'terminal_impact_unproven: obtaining a job/export handle, signed URL, or cache ack is an intermediate capability, ' +
  'NOT terminal impact — fetch the target resource with the derived URL/handle to prove unauthorized foreign-tenant data exposure or privileged ' +
  'state mutation'
export const MA_PROOF_REQUIRED =
  'missing_authentication_kernel_proof_required: settle CWE-306 via ctx.prove_access_boundary (1-hop kernel proofReceipt).'
export const MUT_CTRL_HINT =
  'terminal_control_missing: for a state-mutation / approval / auth-logic terminal, record a clean pre-mutation denied control (401/403/404, ' +
  "role: 'control') on the SAME terminal route with the SAME credential against an untouched entity BEFORE the enabling upstream mutation"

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
        // Only loop members name the loop: an alias that merely leads in must not pick its own key.
        const walked = [...seen]
        cur = walked.slice(walked.indexOf(nxt)).sort()[0]!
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
