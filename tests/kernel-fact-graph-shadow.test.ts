/**
 * Micro-Kernel v2 Cut C3b — `EvidenceFactGraph` AND-Shadowing Harness & Helper Consolidation Guard.
 *
 * Runs `buildEvidenceFactGraph` + the live `hasPublicAccessVeto` predicate in AND-shadowing verification across
 * the entire pinned parity corpus (`tests/parity/corpus/*.json`) and asserts:
 *   1. Deterministic, integrity-clean `EvidenceFactGraph` construction over 100% of corpus cases;
 *   2. Zero FP flips (`confirmed: false` stays `false`) and zero TP losses (`confirmed: true` stays
 *      `true`) under AND-shadowing (`legacyConfirmed && shadowPredicatesOk`);
 *   3. Independent FactGraph rejection across targeted bypass classes (public route / public-at-creation,
 *      denied GraphQL 200+errors[], canary reflection, innermost object binding, job stubs); bypasses whose
 *      only shadow predicate was the deleted dead dispatcher pin the production oracle rejection instead;
 *   4. Exact boundary semantics of consolidated pure helpers (`isHttp2xx`, `isHttpAuthDenied`,
 *      `isHttpDeniedOrNotFound`) exported from `src/server/kernel/index.ts`;
 *   5. Manifest registration and the kernel structural guard (every manifest file present; line length is
 *      owned by the oxfmt gate since KERNEL-OXFMT PR-3).
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { HostWireAuthCustody, WireCsrfBinding } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  buildEvidenceFactGraph,
  evaluateTenancyCanary,
  hasPublicAccessVeto,
  isAuthDenied,
  isFactExchangeArm,
  isHttp2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
  isSubstantiveSuccess,
  type FactExchangeArm,
  type IntraTenantRbacExchange,
  type IntraTenantRolePremise,
  type MintedCanaryInput,
  type PublicAccessVetoQuery,
  type RawFactExchangeInput,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ProofReceipt, type ReceiptOobEvent, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { buildCompositeVerifyOptionsFromGrant } from './helpers/composite-grant-test-options.ts'
import { runKernelGuards } from '../scripts/check-kernel-guards.ts'
import { loadKernelManifestStrict } from '../scripts/gen-kernel-manifest.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c3b-and-shadow-signing-key-24680'
const ORIGIN = 'http://127.0.0.1:4410'
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface Persona {
  handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string
}
interface Exchange {
  id: string; arm: 'control' | 'probe' | 'setup' | 'cleanup'; op?: string; method: string; pathAndQuery: string; persona: string | null
  status: number; mediaType: string; responseHeaders: Record<string, string>; body: string; requestJson?: unknown
  requestHeaders?: Record<string, string>; originOverride?: string; actorRoleLabel?: string; durationMs?: number
  startedAtOffsetMs?: number; endedAtOffsetMs?: number; raceBatchId?: string; emittedCapabilities?: string[]
  /** QA-08B119959: host transcript seq (mirrors kernel-parity-pin `hostSeq`; equal = concurrent rank). */
  hostSeq?: number
  consumedCapabilities?: string[]; actorCapability?: string; cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  replayAttempt?: HostTranscriptEntry['replayAttempt']
  actorCapabilitySourcePersona?: string; oobToken?: string; oobHit?: boolean; executedSentinels?: string[]
  wireCredentialProvenance?: WireCredentialProvenance
  /** Mirrors kernel-parity-pin: broker custody the live seam seals on this exchange (its persona Cookie is stripped). */
  wireAuthCustody?: HostWireAuthCustody
  /** Mirrors kernel-parity-pin: the broker CSRF binder's sealed pre-redaction wire binding (names only). */
  csrfWireBinding?: WireCsrfBinding
}
interface Comp {
  /** Worker-authored causal edges (the host never infers a DAG for the receipt). */
  causalEdges?: CompositeProofReceipt['causalEdges']
  chainId: string; terminalVulnClass: string; capabilityToken?: string; claimedDelta: string; singleHop?: boolean
  omitTerminalExchangeId?: boolean; attackerPersonas?: string[]; forbiddenShortcutPersonas?: string[]
  hop1TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  hop2TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  preChainControlIds?: string[]; postChainReadbackIds?: string[]; terminalExchangeId?: string
  /** Sign the declared host clocks (`startedAt`/`endedAt` from the offsets), mirroring kernel-parity-pin. */
  hostClocks?: boolean
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; modeAFailureExchangeId?: string
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
  /** Dedicated foreign-owner readbacks (`terminalImpact.textExportCorroborationExchangeIds`); never hop members. */
  textExportCorroborationIds?: string[]
}
interface Label {
  cwe?: string; category?: string; title?: string; impact?: string; claimedImpact?: string; claimedBoundary?: string; vulnClass?: string
}
interface CorpusCase {
  id: string; side: 'tp' | 'fp' | 'retest'; archetype: string; canonicalLabel: Label
  paths: Record<string, boolean | undefined>; expected: { confirmed: boolean }
  personas: Persona[]; exchanges: Exchange[]; composite?: Comp
  /** Self-describing tenancy pin: kernel-parity-pin routes the case to the tenancy oracle before any receipt path. */
  tenancyPin?: unknown
  proofReceipt?: {
    vulnClass?: string; targetMethod?: string; targetPathAndQuery?: string; claimedDelta?: string; oobEventIds?: string[]
    oobEvents?: CorpusOobEvent[]; mintRedirectCanary?: boolean; mintBooleanPair?: unknown; timingChallenge?: unknown
    browserTraces?: unknown[]; conservedBalance?: unknown
  }
}
interface CorpusOobEvent {
  id: string; canaryId?: string; token?: string; targetOrigin?: string | null; delivered: boolean; stage?: 'immediate' | 'late'
  latencyMs?: number; receivedAtOffsetMs: number; injectedAtOffsetMs?: number; custodyBoundary?: ReceiptOobEvent['custodyBoundary'] | null
}

const parseJson = (b: string): unknown => { try { return JSON.parse(b) } catch { return undefined } }

function loadCorpus(): CorpusCase[] {
  return readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusCase)
}

function mapArm(arm: Exchange['arm']): FactExchangeArm {
  return isFactExchangeArm(arm) ? arm : 'other'
}

function buildFactGraphForCase(
  c: CorpusCase,
  seqOverride?: Readonly<Record<string, number>>,
  extraCanaries?: readonly MintedCanaryInput[],
) {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const ordered = c.exchanges.map((ex, idx) => ({ ex, seq: seqOverride?.[ex.id] ?? idx + 1 }))
    .sort((a, b) => a.seq - b.seq)
  const inputs: RawFactExchangeInput[] = ordered.map(({ ex, seq }) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const reqHeaders: Record<string, string> = { ...(ex.requestHeaders ?? {}) }
    if (p) reqHeaders[p.headerName.toLowerCase()] = p.headerValue
    const respJson = parseJson(ex.body)
    return {
      exchangeId: ex.id,
      seq,
      origin: ex.originOverride ?? ORIGIN,
      method: ex.method,
      pathAndQuery: ex.pathAndQuery,
      arm: mapArm(ex.arm),
      actorPersona: p?.handle ?? ex.actorCapability ?? null,
      tenant: p?.tenant ?? null,
      role: p?.role ?? null,
      cleanSession: true,
      status: ex.status,
      requestHeaders: reqHeaders,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson, requestBody: JSON.stringify(ex.requestJson) } : {}),
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      ...(respJson !== undefined ? { responseJson: respJson } : {}),
      ...(ex.emittedCapabilities ? { emittedCapabilities: ex.emittedCapabilities } : {}),
      ...(ex.consumedCapabilities ? { consumedCapabilities: ex.consumedCapabilities } : {}),
    }
  })
  const mintedCanaries: MintedCanaryInput[] = [...(extraCanaries ?? [])]
  if (mintedCanaries.length === 0) {
    const seen = new Set<string>()
    for (const { ex, seq } of ordered) {
      const m = TENANCY_CANARY_RE.exec(ex.body) ?? TENANCY_CANARY_RE.exec(JSON.stringify(ex.requestJson ?? ''))
      if (m && !seen.has(m[0])) {
        seen.add(m[0])
        const p = ex.persona ? byHandle.get(ex.persona) : undefined
        mintedCanaries.push({ value: m[0], tenant: p?.tenant ?? null, persona: p?.handle ?? null, mintExchangeId: ex.id, mintSeq: seq })
      }
    }
  }
  return buildEvidenceFactGraph({ exchanges: inputs, mintedCanaries })
}

function grantFor(personas: readonly Persona[]): ReturnType<typeof makeLabGrant> {
  return makeLabGrant(ORIGIN, {
    tier: 3,
    personas: new Map(personas.map((p, idx) => [p.handle, {
      id: `persona-${idx}-${p.handle}`, handle: p.handle, roleLabel: p.roleLabel, originAllowlist: [ORIGIN],
      authKind: p.auth === 'bearer' ? 'bearer' as const : p.auth === 'cookie' ? 'cookie' as const : 'header' as const,
      headerName: p.headerName, secret: p.headerValue.replace(/^Bearer\s+/i, ''), canaryMarkers: [],
    }])),
  })
}

/** TP proof receipt that only confirms with host-minted oracle inputs (pinned by path-parity's minting `verifyReceipt` harness). */
const needsHostMintedOracle = (c: CorpusCase): boolean => {
  const pr = c.proofReceipt
  return c.side === 'tp' && Boolean(pr && (pr.mintBooleanPair || pr.timingChallenge || pr.mintRedirectCanary
    || pr.browserTraces?.length || pr.conservedBalance))
}

/** Offline `verifyReceipt` replay (mirrors kernel-parity-pin `proofReceiptVerdict`, incl. recorded OOB events). */
function legacyProofReceiptConfirmed(c: CorpusCase): boolean {
  const pr = c.proofReceipt!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const base = 1_700_000_000_000
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    return {
      exchangeId: ex.id, seq: ex.hostSeq ?? idx + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: base + idx * 100,
      ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
      ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
      ...(ex.csrfWireBinding ? { csrfWireBinding: ex.csrfWireBinding } : {}),
      step: {
        id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
        status: ex.status, actor: { handle: p?.handle ?? null, role: p?.role ?? null, tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
  const probeEx = c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges[c.exchanges.length - 1]!
  const oobEvents: ReceiptOobEvent[] = (pr.oobEvents ?? []).map(e => ({
    id: e.id, delivered: e.delivered, receivedAtMs: base + e.receivedAtOffsetMs,
    ...(e.canaryId !== undefined ? { canaryId: e.canaryId } : {}),
    ...(e.token !== undefined ? { token: e.token } : {}),
    ...(e.targetOrigin !== undefined ? { targetOrigin: e.targetOrigin } : {}),
    ...(e.stage !== undefined ? { stage: e.stage } : {}),
    ...(e.latencyMs !== undefined ? { latencyMs: e.latencyMs } : {}),
    ...(e.injectedAtOffsetMs !== undefined ? { injectedAtMs: base + e.injectedAtOffsetMs } : {}),
    ...(e.custodyBoundary ? { custodyBoundary: e.custodyBoundary } : {}),
  }))
  const receipt: ProofReceipt = {
    vulnClass: (pr.vulnClass ?? 'auth_bypass') as ProofReceipt['vulnClass'],
    target: { origin: ORIGIN, method: pr.targetMethod ?? probeEx.method, pathAndQuery: pr.targetPathAndQuery ?? probeEx.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId), browserTraceIds: [],
    oobEventIds: pr.oobEventIds ?? oobEvents.map(e => e.id),
    claimedDelta: pr.claimedDelta ?? c.canonicalLabel.impact ?? c.id,
  }
  return verifyReceipt(receipt, { entries, ...(oobEvents.length > 0 ? { oobEvents } : {}) }).confirmed
}

function legacyCompositeConfirmed(c: CorpusCase): boolean {
  const comp = c.composite!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const capHandle = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const entries: HostTranscriptEntry[] = []
  let ts = 1_700_000_000_000
  const clockBase = ts
  c.exchanges.forEach((ex, i) => {
    ts = comp.hostClocks ? clockBase + (ex.startedAtOffsetMs ?? 0) : ts + 250
    const clock = comp.hostClocks ? { startedAt: ts, endedAt: clockBase + (ex.endedAtOffsetMs ?? 0) } : {}
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    const emitted = ex.emittedCapabilities ?? (capHandle && ex.id === 'hop1_ex' ? [capHandle] : undefined)
    const consumed = ex.consumedCapabilities ?? (capHandle && ex.id === 'hop2_prb' ? [capHandle] : undefined)
    const capActor = !p && consumed?.length ? consumed[0]! : null
    const step: ImpactStep = {
      id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: {
        handle: p?.handle ?? capActor, role: p?.role ?? null, tenant: p?.tenant ?? null,
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: null,
      },
      ...(json !== undefined ? { json } : {}), body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      responseHeaders: ex.responseHeaders,
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id, step, seq: i + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: ts, actorPersona: p?.handle ?? capActor,
      actorRoleLabel: ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (p?.roleLabel ?? null), cleanSession: true,
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
      ...(ex.cryptoAttestations ? { cryptoAttestations: ex.cryptoAttestations } : {}),
      ...(ex.replayAttempt ? { replayAttempt: ex.replayAttempt } : {}),
      ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
      ...clock,
    }
    entries.push({ ...base, hostSignature: signHostRecord(base, SIGNING_KEY) })
  })
  const hop = (id: string, t: { method: string; pathAndQuery: string }, o: Comp['hop1TargetOverride'], exchangeIds: string[], delta: string,
    produced: string[], consumed: string[]): CompositeProofReceipt['hops'][number] => ({
    hopId: id, surface: 'http', exchangeIds, oobEventIds: [], browserTraceIds: [], claimedDelta: delta,
    target: { origin: o?.origin ?? ORIGIN, method: o?.method ?? t.method, pathAndQuery: o?.pathAndQuery ?? t.pathAndQuery },
    producedCapabilities: produced, consumedCapabilities: consumed,
  })
  const impact = (terminalHopId: string, termId: string, pre: string[], post: string[]): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId, ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }), claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta, preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post,
    ...(comp.textExportCorroborationIds?.length ? { textExportCorroborationExchangeIds: comp.textExportCorroborationIds } : {}),
    ...(comp.v8OracleInput
      ? { oracleFamily: comp.v8OracleInput.family as CompositeProofReceipt['terminalImpact']['oracleFamily'], oracleInput: comp.v8OracleInput.rawInput }
      : {}),
  })
  let receipt: CompositeProofReceipt
  if (comp.singleHop) {
    const last = c.exchanges[c.exchanges.length - 1]!
    const term = c.exchanges.find(e => e.id === (comp.terminalExchangeId ?? last.id)) ?? last
    const pre = comp.preChainControlIds ?? c.exchanges.filter(e => e.arm === 'control').map(e => e.id)
    const post = comp.postChainReadbackIds ?? []
    const hopIds = c.exchanges.filter(e => !pre.includes(e.id) && !post.includes(e.id)).map(e => e.id)
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, causalEdges: [],
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
      ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
      hops: [hop('hop_1', term, comp.hop1TargetOverride, hopIds.length > 0 ? hopIds : [term.id], comp.claimedDelta, [], [])],
      terminalImpact: impact('hop_1', term.id, pre, post),
    }
  } else {
    const h1 = c.exchanges.find(e => e.id === 'hop1_ex')!
    const h2 = c.exchanges.find(e => e.id === 'hop2_prb')!
    const h2c = c.exchanges.find(e => e.id === 'hop2_ctl')
    const h1Ids = [h1.id, ...c.exchanges.filter(e => e.id.startsWith('hop1_') && e.id !== 'hop1_ex').map(e => e.id)]
    const caps = capHandle ? [capHandle] : []
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass,
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
      ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
      hops: [
        hop('hop_1', h1, comp.hop1TargetOverride, h1Ids, 'Minted cross-tenant capability handle.', caps, []),
        hop('hop_2', h2, comp.hop2TargetOverride, h2c ? [h2c.id, h2.id] : [h2.id], comp.claimedDelta, [], caps),
      ],
      causalEdges: comp.causalEdges ?? (capHandle
        ? [{ fromHopId: 'hop_1', toHopId: 'hop_2', kind: 'value_binding', capabilityHandle: capHandle, sourceExchangeId: h1.id, targetExchangeId: h2.id }]
        : []),
      terminalImpact: impact('hop_2', h2.id, comp.preChainControlIds ?? (h2c ? [h2c.id] : []), comp.postChainReadbackIds ?? []),
    }
  }
  const hostOpts = buildCompositeVerifyOptionsFromGrant(grantFor(c.personas))
  return verifyCompositeReceipt(receipt, { entries }, {
    ...(hostOpts?.accountAliases ? hostOpts : {}),
    signingKey: SIGNING_KEY,
    ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
    ...(comp.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas } : {}),
  }).confirmed
}

const parseQuery = (pathAndQuery: string): Record<string, string> => {
  const raw = pathAndQuery.split('#')[0] ?? ''
  const i = raw.indexOf('?')
  const out: Record<string, string> = {}
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return out
}

function toOracleExchange(c: CorpusCase, ex: Exchange, seq: number): TenancyCanaryExchange & IntraTenantRbacExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = parseJson(ex.body)
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery, query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

interface TenancyShadowSpec {
  mode: 'read' | 'write' | 'delete'
  anchor: string
  after?: string
  anon: string
  seq?: Readonly<Record<string, number>>
  expectFactGraphReject?: boolean
  /** Bypass rejected by the production oracle only (its shadow predicate was the deleted dead dispatcher). */
  expectOracleReject?: boolean
  /** Caller-split named third-tenant denied controls (B10a: a listing probe's anon 401 alone never scopes its audience). */
  controls?: readonly string[]
  victimCanary?: string
}

const TENANCY_SHADOW_SPECS: Readonly<Record<string, TenancyShadowSpec>> = {
  'v10-tenancy-canary-sanitized-subset-collection-read-tp': { mode: 'read', anchor: 'entitled', anon: 'denied', controls: ['third'] },
  'v10-tenancy-canary-cross-tenant-read-tp': { mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, prb: 2, denied: 3 } },
  // C-BIND-2: GraphQL denied-control selection binds the decoded operation (clean twin + repeated-key control).
  'v10-tenancy-canary-cbind2-graphql-denied-control-tp': {
    mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-cbind2-denied-control-repeated-operation-key-fp': {
    mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, prb: 2, denied: 3 }, expectOracleReject: true,
  },
  'v10-tenancy-canary-r305-cbind2-json-only-denied-control-other-operation-fp': {
    mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, prb: 2, denied: 3 }, expectOracleReject: true,
  },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'denied', seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'v10-tenancy-canary-denied-graphql-error-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', expectFactGraphReject: true },
  'v10-tenancy-canary-intervening-share-fp': {
    mode: 'read', anchor: 'entitled', anon: 'denied', seq: { entitled: 1, share: 2, prb: 3, denied: 4 }, expectOracleReject: true,
  },
  'v10-tenancy-canary-public-route-fp': { mode: 'read', anchor: 'entitled', anon: 'anon', expectFactGraphReject: true },
  'v10-tenancy-canary-reflection-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', expectFactGraphReject: true },
  'v10-tenancy-canary-unminted-fp': { mode: 'read', anchor: 'entitled', anon: 'denied', victimCanary: 'example-canary-value' },
  'v10-tenancy-canary-opus-bypass-public-at-create-offobject-control-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_other_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp': {
    mode: 'delete', anchor: 'before', after: 'after_other_persona', anon: 'anon_same_object',
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after_other_persona: 4 }, expectOracleReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_pre_creation', expectOracleReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-innermost-object-binding-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-attacker-item-first-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-negated-private-visible-to-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object',
    seq: { pre_anchor_grant: 1, setup: 2, prb: 3, anon_same_object: 4 }, expectOracleReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-discoverable-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-hidden-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-published-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r4-create-visible-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-invisible-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-nested-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
  'v10-tenancy-canary-opus-bypass-r5-create-unpublished-false-fp': {
    mode: 'read', anchor: 'setup', anon: 'anon_same_object', expectFactGraphReject: true,
  },
}

const isPinnable = (c: CorpusCase): boolean =>
  c.side !== 'retest' && Boolean(c.paths.composite || (c.paths.proofReceipt && c.proofReceipt && !needsHostMintedOracle(c)))
    || TENANCY_CASE_RE.test(c.id) || INTRA_RBAC_CASE_RE.test(c.id)

test('C3b FactGraph build: 100% of parity corpus cases build deterministically with integrity.ok=true', () => {
  const corpus = loadCorpus()
  assert.ok(corpus.length >= 210, `expected >= 210 corpus cases, got ${corpus.length}`)
  for (const c of corpus) {
    const g1 = buildFactGraphForCase(c)
    const g2 = buildFactGraphForCase(c)
    // FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: an FP fixture whose wire repeats a header name once case-folded fails
    // integrity closed by design; every other integrity failure (and any TP one) stays a harness defect.
    const { ok, repeatedHeaderExchangeIds, ...seqIntegrity } = g1.integrity
    const repeatedHeaderOnly = repeatedHeaderExchangeIds.length > 0 && Object.values(seqIntegrity).every(ids => ids.length === 0)
    assert.ok(ok || (c.side === 'fp' && repeatedHeaderOnly), `${c.id}: FactGraph integrity failed: ${JSON.stringify(g1.integrity)}`)
    assert.equal(Object.isFrozen(g1), true, `${c.id}: FactGraph must be frozen`)
    assert.equal(g1.exchanges.length, c.exchanges.length, `${c.id}: exchange count mismatch`)
    assert.deepEqual(
      g1.exchanges.map(e => [e.exchangeId, e.seq, e.operationKey, e.semanticOutcome, e.isSubstantive]),
      g2.exchanges.map(e => [e.exchangeId, e.seq, e.operationKey, e.semanticOutcome, e.isSubstantive]),
      `${c.id}: buildEvidenceFactGraph must be deterministic`,
    )
    for (const ex of g1.exchanges) {
      if (isHttpAuthDenied(ex.status)) {
        assert.equal(isAuthDenied(ex), true, `${c.id}/${ex.exchangeId}: 401/403 must satisfy isAuthDenied`)
      }
      if (!isHttp2xx(ex.status)) {
        assert.equal(isSubstantiveSuccess(ex), false, `${c.id}/${ex.exchangeId}: non-2xx must fail isSubstantiveSuccess`)
      }
    }
  }
})

test('C3b AND-shadowing: tenancy-canary & intra-tenant-RBAC corpus (0 TP losses, 0 FP flips, targeted FactGraph catches)', () => {
  const corpus = loadCorpus()
  const tenancyCases = corpus.filter(c => TENANCY_CASE_RE.test(c.id))
  const rbacCases = corpus.filter(c => INTRA_RBAC_CASE_RE.test(c.id))
  assert.ok(tenancyCases.length >= 16, 'expected tenancy-canary corpus cases')
  assert.ok(rbacCases.length >= 4, 'expected intra-tenant-rbac corpus cases')

  for (const c of tenancyCases) {
    const spec = TENANCY_SHADOW_SPECS[c.id]
    const exchanges = c.exchanges.map((ex, idx) => toOracleExchange(c, ex, spec?.seq?.[ex.id] ?? idx + 1))
    const byId = new Map(exchanges.map(e => [e.exchangeId, e]))
    const probe = exchanges[c.exchanges.findIndex(e => e.arm === 'probe')]!
    const anchor = spec ? byId.get(spec.anchor)! : exchanges[0]!
    const after = spec?.after ? byId.get(spec.after) : undefined
    const anon = spec?.anon ? [byId.get(spec.anon)!].filter(Boolean) : exchanges.filter(e => e.actorPersona === null && e.exchangeId !== probe.exchangeId)
    const victimCanary = spec?.victimCanary ?? TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0]
      ?? TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0] ?? ''
    const probeText = JSON.stringify(probe.requestBody ?? '')
    const mutationCanary = [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
      .map(m => m[0]).find(t => t !== victimCanary)
    const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(after ? [after.exchangeId] : [])])
    const ledger: TenancyCanaryInput['hostMintLedger'] = [
      { canary: victimCanary, ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed', mintedInExchangeId: anchor.exchangeId },
      ...(spec?.mode === 'write' && mutationCanary
        ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '', purpose: 'attacker_mutation' as const }]
        : []),
    ]
    const legacy = evaluateTenancyCanary({
      mode: spec?.mode ?? 'read', victimCanary, hostMintLedger: ledger, priorRunGrants: [],
      ...(spec?.mode === 'write' && mutationCanary ? { mutationCanary } : {}),
      ...(spec?.mode === 'read' || !spec ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
      probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
      anonExchanges: anon, controlExchanges: (spec?.controls ?? []).map(id => byId.get(id)!),
      transcript: exchanges.filter(e => !excluded.has(e.exchangeId)),
    })

    // Build FactGraph & run AND-shadowing predicates
    const graph = buildFactGraphForCase(c, spec?.seq, [
      ...(victimCanary ? [{ value: victimCanary, tenant: anchor.actorTenant, persona: anchor.actorPersona, mintExchangeId: anchor.exchangeId, mintSeq: anchor.seq }] : []),
      ...(mutationCanary ? [{ value: mutationCanary, tenant: probe.actorTenant, persona: probe.actorPersona, mintExchangeId: probe.exchangeId, mintSeq: probe.seq }] : []),
    ])
    const probeFact = graph.exchangesById.get(probe.exchangeId)!
    const anchorFact = graph.exchangesById.get(anchor.exchangeId)!
    const targetObj = anchorFact.objectIds[0] ?? probeFact.objectIds[0] ?? null
    const checks: PublicAccessVetoQuery[] = [
      { probeExchangeId: probe.exchangeId, anchorExchangeId: anchor.exchangeId, targetObjectId: targetObj },
    ]
    const outcomes = checks.map(q => hasPublicAccessVeto(graph, q))
    const probeOk = isSubstantiveSuccess(probeFact) || (spec?.mode === 'delete' && isHttp2xx(probeFact.status))
    const notReflected = (graph.reflectedCanaries.get(probe.exchangeId)?.length ?? 0) === 0
    const shadowOk = graph.integrity.ok && probeOk && notReflected && outcomes.every(o => o.ok)
    const andShadowed = legacy.confirmed && shadowOk

    assert.equal(andShadowed, c.expected.confirmed, `${c.id}: AND-shadow mismatch (legacy=${legacy.confirmed}, shadowOk=${shadowOk}, outcomes=${JSON.stringify(outcomes)})`)
    if (spec?.expectFactGraphReject) {
      assert.equal(shadowOk, false, `${c.id}: expected FactGraph shadow predicates to independently reject bypass`)
    }
    if (spec?.expectOracleReject) {
      assert.equal(legacy.confirmed, false, `${c.id}: expected the production tenancy-canary oracle to reject bypass`)
    }
  }

  // Intra-tenant RBAC TP & FP AND-shadowing
  // R3-05 731dba77eccc: the corpus rotation REPLACES key_1 (an FP pin now: no stable record id); the TP relabels in place.
  const rbacRotation = rbacCases.find(c => c.id === 'v10-intra-tenant-rbac-member-owner-tp')!
  const rbacTp = {
    ...rbacRotation,
    exchanges: rbacRotation.exchanges.map(e =>
      typeof e.body === 'string' ? { ...e, body: e.body.replaceAll('"key_2"', '"key_1"') } : e,
    ),
  }
  const rbacSeq = { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_rotate: 3, before: 4, prb: 5, denied: 6, after: 7 }
  const rbacEx = rbacTp.exchanges.map(e => toOracleExchange(rbacTp, e, rbacSeq[e.id as keyof typeof rbacSeq]!))
  const rbacById = new Map(rbacEx.map(e => [e.exchangeId, e]))
  const rbacProbe = rbacById.get('prb')!
  const opKey = decodeProtocolRequest({ origin: ORIGIN, method: rbacProbe.method, path: rbacProbe.path }).operationKey
  const premise: IntraTenantRolePremise = {
    kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: opKey,
    effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
  }
  const rbacLegacy = evaluateIntraTenantRbac({
    probeExchange: rbacProbe, premise, targetTenant: 'tenant-a',
    privilegedControlExchange: rbacById.get('owner_rotate')!, beforeReadExchange: rbacById.get('before')!,
    afterReadExchange: rbacById.get('after')!, readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90',
    readbackField: 'label', anonExchanges: [rbacById.get('denied')!],
    transcript: rbacEx.filter(e => e.exchangeId !== 'prb'),
  })
  const rbacGraph = buildFactGraphForCase(rbacTp, rbacSeq)
  const rbacShadow = [hasPublicAccessVeto(rbacGraph, { probeExchangeId: 'prb', anchorExchangeId: 'before' })]
  assert.equal(rbacLegacy.confirmed && rbacShadow.every(o => o.ok), true, 'intra-tenant RBAC TP must stay confirmed under AND-shadowing')

  for (const fp of rbacCases.filter(c => c.side === 'fp')) {
    const g = buildFactGraphForCase(fp)
    assert.equal(g.integrity.ok, true)
    assert.equal(fp.expected.confirmed, false)
  }
})

test('C3b AND-shadowing: full composite & proof-receipt parity corpus (0 FP flips, 0 TP losses)', () => {
  // Mirror kernel-parity-pin dispatch: a case carrying an inline `tenancyPin` is judged by the tenancy oracle
  // (`tenancyVerdict`), never by its receipt path, so a receipt replay alone is not its verdict.
  const corpus = loadCorpus().filter(c => isPinnable(c) && c.tenancyPin === undefined
    && !TENANCY_CASE_RE.test(c.id) && !INTRA_RBAC_CASE_RE.test(c.id))
  let tpChecked = 0
  let fpChecked = 0
  for (const c of corpus) {
    const legacyConfirmed = c.paths.composite ? legacyCompositeConfirmed(c) : legacyProofReceiptConfirmed(c)
    const graph = buildFactGraphForCase(c)

    // Integrity + non-contradiction shadow predicate over every composite / proof-receipt case:
    // a broken transcript or a confirmed finding whose probe is non-2xx on a pure HTTP read/write
    // would fail; here we AND-shadow `graph.integrity.ok` plus public-access-veto on private-object TPs.
    const shadowChecks: PublicAccessVetoQuery[] = []
    if (c.paths.composite && c.composite && !c.composite.singleHop) {
      const h2 = graph.exchangesById.get('hop2_prb')
      const h1 = graph.exchangesById.get('hop1_ex')
      const isPrivateAuthz = /^(?:bola|idor|bfla|dual_tenant_abac|privilege_escalation)$/i.test(c.composite.terminalVulnClass)
      if (h2 && h1 && isPrivateAuthz && !h2.isAnonymous) {
        shadowChecks.push({ probeExchangeId: h2.exchangeId, anchorExchangeId: h1.exchangeId })
      }
    }
    const shadowOk = graph.integrity.ok && shadowChecks.every(q => hasPublicAccessVeto(graph, q).ok)
    const andShadowed = legacyConfirmed && shadowOk

    assert.equal(andShadowed, c.expected.confirmed, `${c.side.toUpperCase()} ${c.id}: AND-shadow expected=${c.expected.confirmed}, legacy=${legacyConfirmed}, shadowOk=${shadowOk}`)
    if (c.side === 'tp') tpChecked += 1
    else fpChecked += 1
  }
  assert.ok(tpChecked >= 40, `expected >= 40 composite/proof-receipt TPs shadowed, got ${tpChecked}`)
  assert.ok(fpChecked >= 150, `expected >= 150 composite/proof-receipt FPs shadowed, got ${fpChecked}`)

  // Dedicated Cut C3b FP bypass case: queued job stub 200 + 403 control must fail both legacy and FactGraph substantive check
  const c3bCase = corpus.find(c => c.id === 'mk-c3b-shadow-helper-consolidation-fp')
  assert.ok(c3bCase, 'mk-c3b-shadow-helper-consolidation-fp corpus case must exist')
  const c3bGraph = buildFactGraphForCase(c3bCase)
  const c3bCtrl = c3bGraph.exchangesById.get('hop2_ctl')!
  const c3bProbe = c3bGraph.exchangesById.get('hop2_prb')!
  assert.equal(isHttpAuthDenied(c3bCtrl.status), true)
  assert.equal(isAuthDenied(c3bCtrl), true)
  assert.equal(isHttp2xx(c3bProbe.status), true)
  assert.equal(isSubstantiveSuccess(c3bProbe), false, 'queued job stub 200 must be rejected by isSubstantiveSuccess')
  assert.equal(legacyCompositeConfirmed(c3bCase), false)

  // Dedicated Cut C4a N2 FP bypass case: auth_bypass with 404 control + 200 probe must never pass isHttpAuthDenied or verifyReceipt
  const c4aCase = loadCorpus().find(c => c.id === 'mk-c4a-auth-bypass-404-control-fp')
  assert.ok(c4aCase, 'mk-c4a-auth-bypass-404-control-fp corpus case must exist')
  const c4aGraph = buildFactGraphForCase(c4aCase)
  const c4aCtrl = c4aGraph.exchangesById.get('ctl')!
  const c4aProbe = c4aGraph.exchangesById.get('prb')!
  assert.equal(isHttpAuthDenied(c4aCtrl.status), false, '404 control must NEVER satisfy isHttpAuthDenied')
  assert.equal(isAuthDenied(c4aCtrl), false, '404 control must NEVER satisfy isAuthDenied')
  assert.equal(isHttpDeniedOrNotFound(c4aCtrl.status), true, '404 control satisfies isHttpDeniedOrNotFound')
  assert.equal(isHttp2xx(c4aProbe.status), true)
  const c4aEntries: ReceiptTranscriptEntry[] = c4aCase.exchanges.map((ex, idx) => ({
    exchangeId: ex.id, seq: idx + 1, origin: ORIGIN, timestampMs: 1_700_000_000_000 + idx * 100,
    step: {
      id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
      status: ex.status, actor: { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
      json: parseJson(ex.body), body: ex.body, requestHeaders: ex.requestHeaders ?? {}, responseHeaders: ex.responseHeaders,
    },
  }))
  const c4aVerdict = verifyReceipt({
    vulnClass: 'auth_bypass', target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/admin/audit-log' },
    exchangeIds: ['ctl', 'prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: '404 control paired with 200 probe',
  }, { entries: c4aEntries })
  assert.equal(c4aVerdict.confirmed, false, 'auth_bypass with 404 control must fail closed')
})

test('C3b consolidated pure helpers: exact boundary semantics exported from kernel facade', () => {
  for (const ok of [200, 201, 202, 204, 206, 299]) assert.equal(isHttp2xx(ok), true, `isHttp2xx(${ok})`)
  for (const bad of [0, -200, 100, 199, 300, 302, 400, 401, 403, 404, 500, Number.NaN, Number.POSITIVE_INFINITY, null, undefined]) {
    assert.equal(isHttp2xx(bad), false, `isHttp2xx(${String(bad)})`)
  }
  assert.equal(isHttpAuthDenied(401), true)
  assert.equal(isHttpAuthDenied(403), true)
  for (const other of [200, 302, 400, 404, 405, 409, 422, 500, null, undefined]) {
    assert.equal(isHttpAuthDenied(other), false, `isHttpAuthDenied(${String(other)})`)
  }
  for (const denied of [401, 403, 404]) assert.equal(isHttpDeniedOrNotFound(denied), true, `isHttpDeniedOrNotFound(${denied})`)
  for (const other of [200, 302, 400, 405, 410, 500, null, undefined]) {
    assert.equal(isHttpDeniedOrNotFound(other), false, `isHttpDeniedOrNotFound(${String(other)})`)
  }
})

test('C3b manifest registration & structural ratchets: all 5 fact-graph files registered and guards tightened', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  const expectedFactGraph = [
    'src/server/kernel/fact-graph/builder.ts',
    'src/server/kernel/fact-graph/index.ts',
    'src/server/kernel/fact-graph/predicates.ts',
    'src/server/kernel/fact-graph/text-codecs.ts',
    'src/server/kernel/fact-graph/types.ts',
  ]
  for (const rel of expectedFactGraph) {
    assert.equal(manifest.files.has(rel), true, `${rel} must be registered in scripts/kernel-manifest.json`)
  }
  const guards = runKernelGuards({ repoRoot: REPO_ROOT })
  assert.equal(guards.ok, true, `kernel guards failed: ${guards.violations.join('; ')}`)
  assert.equal(guards.manifestFiles, manifest.files.size)
})
