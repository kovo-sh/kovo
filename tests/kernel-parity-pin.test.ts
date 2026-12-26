// @isolated: kernel parity pin runs on the authoritative isolated path, never warm or batched (R3-05)
/**
 * Cut C0 — parity stage/rejecter pin over `tests/parity/corpus/*.json` (read-only).
 *
 * Runs every verdict-bearing corpus case through the same offline confirmation entry points as
 * `tests/path-parity.test.ts` (`verifyCompositeReceipt` for composite cases, `verifyReceipt` for proof-receipt cases,
 * plus the specialized tenancy / intra-tenant RBAC / field-scope oracles) with the canonical label, and pins:
 *   1. the expected `{ confirmed }` verdict (zero FP flips, zero TP losses);
 *   2. a deterministic, non-empty rejection signature on every `confirmed: false` (`side: fp`) case —
 *      `failedStage` + `rejectedBy` for composite receipts, the rule + failure code for proof receipts —
 *      so no rejection is ever silent or reason-free;
 *   3. the exact stage/rejecter signature per FP case (`tests/parity/pin-signatures/<id>.json`) so Cuts C2–C5 cannot
 *      silently move which kernel gate rejects a known bypass. An intentional move updates the pin
 *      in the same reviewed kernel diff.
 * `modernSaas`-only cases need a sqlite Store + RequestBroker and stay pinned by path-parity's modernSaas kernel test.
 * TP proof receipts whose confirmation needs host-minted oracle inputs (boolean pair, timing challenge, redirect canary,
 * browser trace, conserved-balance burst) stay pinned by path-parity's `verifyReceipt` harness, which mints them.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test as nodeTest } from 'node:test'
import { fileURLToPath } from 'node:url'
import { isMainThread } from 'node:worker_threads'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import type { FieldScopeMembershipClaim } from '../src/server/kernel/support/field-scope-membership.ts'
import { evaluateSelfRoleGrant, type SelfRoleGrantInput } from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  evaluateProtocolStateOracle, evaluateStepUpFactorBypass, type ProtocolStateOracleRequest, type StepUpArm, type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { adaptWebhookForgery } from '../src/server/kernel/causal/adapters/webhook-causal-adapter.ts'
import { evaluateIntraTenantRbac, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateTenancyCanary, type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { WireCsrfBinding } from '../src/server/core/ports/kernel-host-ports.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt, type ProofReceipt, type ReceiptOobEvent, type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildCompositeVerifyOptionsFromGrant } from './helpers/composite-grant-test-options.ts'
import '../src/server/terminal-oracle-registry.ts'
import { verifyBooleanTriangleBinding } from '../src/server/proof-kernel/boolean-differential.ts'
import { hasTenancyPin, ownFkWitnessOf, pinRunGrantCustody, resolveTenancyPin } from './helpers/parity-tenancy-pin.ts'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'
import { hasIntraRbacPin, resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'
import {
  foldPinVariants, hasUniversalImpactPins, universalImpactPinVerdict, type ReplayedPinVariant, type UniversalImpactPin,
} from './helpers/parity-universal-impact-pin.ts'
import { assertOobBoundaryPinCausal, oobBoundaryPinCausalDelta, type OobBoundaryPin } from './helpers/oob-boundary-causal-replay.ts'
import { causalEvalExecPinVerdict, causalEvalExecSampleCases, hasCausalEvalExecPins, type CausalEvalExecPin } from './helpers/parity-causal-eval-exec-pin.ts'
import { fileBoundaryPinVerdict, fileBoundarySampleCases, hasFileBoundaryPins, type FileBoundaryPin } from './helpers/parity-file-boundary-pin.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { isJwtCausalPin, jwtCausalPinVerdict } from './helpers/jwt-causal-pin.ts'
import { ModuleWorkerPool, workerFanout } from './helpers/module-worker-pool.ts'

/**
 * The replay worker threads (`ModuleWorkerPool`) import THIS file for its harness only (`replayParityChunk`): off the
 * main thread `test` registers nothing, so a worker never re-runs the suite; the main thread registers every test.
 */
const test: typeof nodeTest = isMainThread ? nodeTest : ((() => undefined) as unknown as typeof nodeTest)


const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c0-parity-pin-signing-key-24680'
const ORIGIN = 'http://127.0.0.1:4410'

interface Persona {
  handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string
  /** Host-attested `SameSite` of the persona's session cookie (omitted: unattested, `null`). */
  sameSite?: 'Strict' | 'Lax' | 'None'
}
interface Exchange {
  id: string; arm: 'control' | 'probe' | 'setup' | 'cleanup'; op?: string; method: string; pathAndQuery: string; persona: string | null
  status: number; mediaType: string; responseHeaders: Record<string, string>; body: string; requestJson?: unknown
  requestHeaders?: Record<string, string>; originOverride?: string; actorRoleLabel?: string; durationMs?: number
  startedAtOffsetMs?: number; endedAtOffsetMs?: number; raceBatchId?: string; emittedCapabilities?: string[]
  consumedCapabilities?: string[]; actorCapability?: string; cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  replayAttempt?: HostTranscriptEntry['replayAttempt']
  actorCapabilitySourcePersona?: string; oobToken?: string; oobHit?: boolean; executedSentinels?: string[]
  /** Broker-observed wire credential provenance (H-14) the host would sign onto this exchange. */
  wireCredentialProvenance?: WireCredentialProvenance
  /** QA-08B119959: host transcript seq for the proof-receipt replay (default: position; equal = concurrent rank). */
  hostSeq?: number
  /** Broker custody the prove host seals on this exchange; its persona credential header is then scrubbed (C104a). */
  wireAuthCustody?: RawFactExchangeInput['wireAuthCustody']
  /** ABN R6/R7: the broker CSRF binder's sealed pre-redaction wire binding (names only), as the host fact log projects it. */
  csrfWireBinding?: WireCsrfBinding
  /** Host attestation of the binary / ZIP upload bytes this exchange sent (the transport's `attestBinaryUpload`). */
  binaryUploadCanariesCarried?: ReceiptTranscriptEntry['binaryUploadCanariesCarried']
}
interface Comp {
  /** Worker-authored causal edges (the host never infers a DAG for the receipt). */
  causalEdges?: CompositeProofReceipt['causalEdges']
  chainId: string; terminalVulnClass: string; oracleFamily?: string
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
  capabilityToken?: string; claimedDelta: string; singleHop?: boolean
  omitTerminalExchangeId?: boolean; attackerPersonas?: string[]; forbiddenShortcutPersonas?: string[]; expectedFailedStage?: string
  hop1TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  hop2TargetOverride?: { origin?: string; method?: string; pathAndQuery?: string }
  preChainControlIds?: string[]; postChainReadbackIds?: string[]; terminalExchangeId?: string
  /** Dedicated foreign-owner readbacks (`terminalImpact.textExportCorroborationExchangeIds`); never hop members. */
  textExportCorroborationIds?: string[]
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'; modeAFailureExchangeId?: string
  /** QA 3e3142deb: sign the declared host clocks (`startedAt`/`endedAt` from the offsets) instead of the untimed 250 ms ladder. */
  hostClocks?: boolean
}
interface Label { cwe?: string; category?: string; title?: string; impact?: string; claimedImpact?: string; claimedBoundary?: string }
interface Case {
  id: string; side: 'tp' | 'fp' | 'retest'; archetype: string; canonicalLabel: Label
  paths: Record<string, boolean | undefined>; expected: { confirmed: boolean; rejectedByOneOf?: string[]; reasonIncludes?: string }
  personas: Persona[]; exchanges: Exchange[]; composite?: Comp
  proofReceipt?: {
    mintRedirectCanary?: boolean; mintBooleanPair?: unknown; timingChallenge?: unknown; browserTraces?: unknown[]
    conservedBalance?: unknown; vulnClass?: string; targetMethod?: string; targetPathAndQuery?: string; claimedDelta?: string
    oobEvents?: CorpusOobEvent[]; oobEventIds?: string[]
  }
  r305OobReceiptPins?: OobReceiptVariantPin[]
  /** Broker-sealed OOB boundary variants, settled on the causal `oob_custody` path (`oob-boundary-causal-replay.ts`). */
  oobBoundaryPins?: readonly OobBoundaryPin[]
  sessionElevationPins?: SessionElevationPins
  decodedPlanePins?: DecodedPlanePins
  /** Self-describing tenancy pin (validated by `resolveTenancyPin`). */
  tenancyPin?: unknown
  /** Self-describing intra-tenant RBAC pin (validated by `resolveIntraRbacPin`). */
  intraRbacPin?: unknown
  /** Self-describing universal-impact variants (`paths.universalImpact: true`; `parity-universal-impact-pin.ts`). */
  c23Pins?: UniversalImpactPin[]
  /** Self-describing `algebraic_eval` / `blind_exec` variants (`paths.causalEvalExec: true`; `parity-causal-eval-exec-pin.ts`). */
  causalEvalExecPins?: CausalEvalExecPin[]
  /** Self-describing file-boundary variants (replayed here under `paths.fileBoundary: true`; `parity-file-boundary-pin.ts`). */
  fileBoundaryPins?: FileBoundaryPin[]
  /** Self-describing field-scope membership witness (auto-discovered; never listed in FIELD_SCOPE_PINS). */
  fieldScopeMembership?: { mints: { exchange: string; objectId: string }[] } & FieldScopeMembershipClaim['witness']
}
interface Verdict { confirmed: boolean; signature: string; reason: string }
/** Corpus OOB callback event: offsets are relative to the transcript base timestamp. */
interface CorpusOobEvent {
  id: string; canaryId?: string; token?: string; targetOrigin?: string | null; delivered: boolean; stage?: 'immediate' | 'late'
  latencyMs?: number; receivedAtOffsetMs: number; injectedAtOffsetMs?: number; custodyBoundary?: ReceiptOobEvent['custodyBoundary'] | null
}
/** R3-05 clean-twin / bypass variant: swaps the K4 custody boundary on the case's recorded OOB events. */
interface OobReceiptVariantPin {
  id: string; side: 'tp' | 'fp'; expected: { confirmed: boolean; reasonCode: string }
  custodyBoundary?: ReceiptOobEvent['custodyBoundary'] | null; events?: { custodyBoundary?: ReceiptOobEvent['custodyBoundary'] | null }[]
}

const parseJson = (b: string): unknown => { try { return JSON.parse(b) } catch { return undefined } }

function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value)) deepFreeze(v)
  }
  return value
}

/**
 * The corpus is read once per file and shared by every subtest. Cases are deep-frozen so a verdict function that
 * mutated its input (making a later subtest see a different case than the files on disk) throws instead.
 */
interface CorpusEntry { fixture: Case }
let corpusMemo: readonly CorpusEntry[] | undefined
function loadCorpus(): readonly CorpusEntry[] {
  corpusMemo ??= deepFreeze(readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
    .map(f => ({ fixture: JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Case })))
  return corpusMemo
}

function grantFor(personas: readonly Persona[]): Parameters<typeof buildCompositeVerifyOptionsFromGrant>[0] {
  return {
    origin: ORIGIN,
    personas: new Map(personas.map((p, idx) => [p.handle, {
      id: `persona-${idx}-${p.handle}`, handle: p.handle, roleLabel: p.roleLabel, originAllowlist: [ORIGIN],
      authKind: p.auth === 'bearer' ? 'bearer' as const : p.auth === 'cookie' ? 'cookie' as const : 'header' as const,
      headerName: p.headerName, secret: p.headerValue.replace(/^Bearer\s+/i, ''), canaryMarkers: [],
    }])),
  }
}

/** Host-signed transcript + CompositeProofReceipt (mirrors path-parity `buildCompositeFixture`). */
function compositeVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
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
      actor: { handle: p?.handle ?? capActor, role: p?.role ?? null, tenant: p?.tenant ?? null,
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: p?.sameSite ?? null },
      ...(json !== undefined ? { json } : {}),
      body: ex.body,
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
  let receipt: CompositeProofReceipt
  const corrob = comp.textExportCorroborationIds ?? []
  const impact = (terminalHopId: string, termId: string, pre: string[], post: string[]): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId, ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }), claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta, preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post,
    ...(corrob.length > 0 ? { textExportCorroborationExchangeIds: corrob } : {}),
    ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
    ...(comp.v8OracleInput
      ? { oracleFamily: comp.v8OracleInput.family as CompositeProofReceipt['terminalImpact']['oracleFamily'], oracleInput: comp.v8OracleInput.rawInput }
      : {}),
  })
  if (comp.singleHop) {
    const last = c.exchanges[c.exchanges.length - 1]!
    const term = c.exchanges.find(e => e.id === (comp.terminalExchangeId ?? last.id)) ?? last
    const pre = comp.preChainControlIds ?? c.exchanges.filter(e => e.arm === 'control').map(e => e.id)
    const post = comp.postChainReadbackIds ?? []
    const hopIds = c.exchanges
      .filter(e => !pre.includes(e.id) && !post.includes(e.id) && !corrob.includes(e.id) && e.id !== comp.modeAFailureExchangeId)
      .map(e => e.id)
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass, causalEdges: [],
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
      hops: [hop('hop_1', term, comp.hop1TargetOverride, hopIds.length > 0 ? hopIds : [term.id], comp.claimedDelta, [], [])],
      terminalImpact: impact('hop_1', term.id, pre, post),
    }
  } else {
    const h1 = c.exchanges.find(e => e.id === 'hop1_ex')!
    const h2 = c.exchanges.find(e => e.id === 'hop2_prb')!
    const h2c = c.exchanges.find(e => e.id === 'hop2_ctl')
    const isHop1Extra = (id: string): boolean => id.startsWith('hop1_') && id !== 'hop1_ex' && !corrob.includes(id)
    const h1Ids = [h1.id, ...c.exchanges.filter(e => isHop1Extra(e.id)).map(e => e.id)]
    const caps = capHandle ? [capHandle] : []
    receipt = {
      chainId: comp.chainId, terminalVulnClass: comp.terminalVulnClass,
      replayMode: comp.replayMode ?? 'fresh_clean_replay',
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
  const res = verifyCompositeReceipt(receipt, { entries }, {
    ...(hostOpts?.accountAliases ? hostOpts : {}),
    signingKey: SIGNING_KEY,
    ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
    ...(comp.forbiddenShortcutPersonas ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas } : {}),
  })
  return {
    confirmed: res.confirmed, reason: res.reason, failedStage: res.failedStage, rejectedBy: res.rejectedBy ?? undefined,
    signature: res.confirmed ? 'confirmed' : `${res.failedStage ?? ''}/${res.rejectedBy ?? '-'}`,
  }
}

// ============================================================================
// v10-P2 specialized pins: tenancy-canary + intra-tenant RBAC/BFLA
//
// These corpus cases describe host-minted cross-tenant / intra-tenant proofs whose facts live in the
// specialized kernel oracles' exchange inputs (`tenancyCanary` / `intraTenantRbac`), not in the legacy
// single-hop receipt shape. They are pinned here against the real entry points so a TP confirms and an FP
// rejects with its exact `rejectedBy`. Each case's inline `tenancyPin` / `intraRbacPin` block (validated by
// tests/helpers/parity-{tenancy,intra-rbac}-pin.ts) only selects which recorded corpus exchanges feed the oracle
// (plus explicit sequence/role-premise metadata); every exchange is the corpus exchange.
// ============================================================================
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

const RBAC_PREMISE_KEY_ROTATION = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey,
  effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
})

const parseQuery = (pathAndQuery: string): Record<string, string> => {
  const raw = pathAndQuery.split('#')[0] ?? ''
  const i = raw.indexOf('?')
  const out: Record<string, string> = {}
  if (i >= 0) for (const [k, v] of new URLSearchParams(raw.slice(i + 1))) out[k] = v
  return out
}
const exchangeBodyJson = (c: Exchange): unknown => parseJson(c.body)

function toTenancyExchange(c: Case, ex: Exchange, seq: number): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  return {
    exchangeId: ex.id, seq, origin: ORIGIN, method: ex.method, path: ex.pathAndQuery, query: parseQuery(ex.pathAndQuery),
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(exchangeBodyJson(ex) !== undefined ? { responseJson: exchangeBodyJson(ex) } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
    ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
  }
}
function toIntraRbacExchange(c: Case, ex: Exchange, seq: number): IntraTenantRbacExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  return {
    exchangeId: ex.id, seq, origin: ex.originOverride ?? ORIGIN, method: ex.method, path: ex.pathAndQuery,
    query: parseQuery(ex.pathAndQuery),
    // Broker custody scrubs the persona credential off the recorded header plane (the live round's view).
    requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(exchangeBodyJson(ex) !== undefined ? { responseJson: exchangeBodyJson(ex) } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
    ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
  }
}

// ============================================================================
// C74 M2: typed kernel citations equal the retired host prose parsers on every pinned tenancy / RBAC verdict.
// The frozen regexes below are the TEST oracle only (the host reads `citations` / `subReason` / `windowMutation`);
// confirmed verdicts carry none of the additive fields, so `confirmed` / `code` stay byte-identical by construction.
// ============================================================================
type TypedKernelFields = {
  readonly confirmed: boolean
  readonly reason: string
  readonly citations?: { readonly exchangeIds: readonly string[]; readonly scope?: string | undefined; readonly role: string } | undefined
  readonly subReason?: string | undefined
  readonly windowMutation?: true | undefined
}
const TYPED_CITATION_ORACLE: readonly (readonly [RegExp, string, string | undefined])[] = [
  [/: run-wide grant (\S+)$/, 'grant', 'run_wide'],
  [/: share\/grant (\S+)$/, 'grant', 'in_window'],
  [/: grant (\S+)$/, 'grant', 'in_window'],
  [/: (?:probe carries a )?victim-issued handle (?:from )?(\S+)$/, 'grant', undefined],
  [/: causal grant provenance \S+ (\S+)$/, 'grant', undefined],
  [/: boundary witness (?!absent$)(\S+)$/, 'entitlement_witness', undefined],
  [/: intervening (\S+)$/, 'intervening', undefined],
]
function assertTypedCitationParity(id: string, res: TypedKernelFields): void {
  const typed = JSON.stringify({ c: res.citations ?? null, s: res.subReason ?? null, w: res.windowMutation ?? null })
  const hit = TYPED_CITATION_ORACLE.map(([re, role, scope]) => [re.exec(res.reason)?.[1], role, scope] as const)
    .find(([got]) => got !== undefined)
  const want = res.confirmed
    ? { c: null, s: null, w: null }
    : {
        c: hit ? { exchangeIds: [hit[0]], ...(hit[2] ? { scope: hit[2] } : {}), role: hit[1] } : null,
        s: /^baseline_id_invalid: small-int FK /.test(res.reason) || /^baseline_object_in_attacker_collection: small-int FK /.test(res.reason) ? 'small_int_fk' : null,
        w: /^intervening_role_mutation: window mutation$/.test(res.reason) ? true : null,
      }
  assert.equal(typed, JSON.stringify(want), `${id}: typed kernel fields drifted from the reason (${res.reason})`)
}

function tenancyVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = resolveTenancyPin(c)
  const exchanges = c.exchanges.map((ex, idx): TenancyCanaryExchange => {
    const hd = cfg.hostDecodedJson?.[ex.id], t0 = toTenancyExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1)
    const rb = cfg.rawRequestBodies?.[ex.id], t1 = rb === undefined ? t0 : { ...t0, requestBody: rb }
    const t = hd === undefined ? t1 : { ...t1, responseJson: hd }, fl = cfg.factLogSeq?.[ex.id]
    const fp = cfg.fingerprints?.[ex.id], tf = fp === undefined ? t : { ...t, credentialFingerprint: fp }
    const ho = cfg.hostOrder?.[ex.id], th = ho === undefined ? tf : { ...tf, sentOrder: ho[0], doneOrder: ho[1] }
    const at = cfg.attestedAuthHeaders?.[ex.id], ta0 = at === undefined ? th : { ...th, attestedAuthHeaders: at }
    const credName = c.personas.find(x => x.handle === ex.persona)?.headerName
    const ta = cfg.credentialFree?.includes(ex.id) && credName
      ? { ...ta0, requestHeaders: Object.fromEntries(Object.entries(ta0.requestHeaders ?? {}).filter(([k]) => k !== credName)) }
      : ta0
    const bin = cfg.responseBinary?.[ex.id], tb0 = bin === undefined ? ta : { ...ta, responseBinary: bin }
    const absent = cfg.absentAnonControls?.[ex.id], tb = absent === undefined ? tb0 : { ...tb0, absentAnonControls: absent }
    return fl === undefined ? tb : { ...tb, factLogSeq: fl }
  })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const hasCanary = (ex: TenancyCanaryExchange): boolean =>
    TENANCY_CANARY_RE.test(ex.responseBody ?? '') || TENANCY_CANARY_RE.test(JSON.stringify(ex.requestBody ?? ''))
  const fallbackAnchor = (): TenancyCanaryExchange => {
    if (cfg.mode === 'read') {
      const setup = exchanges.find(ex => (c.exchanges.find(x => x.id === ex.exchangeId)?.arm === 'setup' || ex.exchangeId === 'setup') && hasCanary(ex))
      const control = exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null && hasCanary(ex))
      return (setup ?? control ?? exchanges[0])!
    }
    return exchanges.find(ex => ex.exchangeId === 'before') ?? exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null)!
  }
  const reid = (ex: TenancyCanaryExchange): TenancyCanaryExchange =>
    cfg.exchangeIdOverrides?.[ex.exchangeId] !== undefined ? { ...ex, exchangeId: cfg.exchangeIdOverrides[ex.exchangeId]! } : ex
  const anchor = cfg.anchor ? byId.get(cfg.anchor)! : fallbackAnchor()
  const beforeRaw = cfg.before ? byId.get(cfg.before) : undefined
  const afterRaw = cfg.after ? byId.get(cfg.after) : undefined
  const before = beforeRaw ? reid(beforeRaw) : undefined
  const after = afterRaw ? reid(afterRaw) : undefined
  const anon = (cfg.anon
    ? cfg.anon.map(id => byId.get(id)!).filter(Boolean)
    : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)).map(reid)
  const controls = (cfg.controls ?? []).map(id => byId.get(id)!).filter(Boolean).map(reid)
  const priorRunGrants = (cfg.priorRunGrants ?? []).map(id => ({ ...byId.get(id)!, exchangeId: cfg.priorRunGrantIds?.[id] ?? id }))
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(beforeRaw ? [beforeRaw.exchangeId] : []),
    ...(afterRaw ? [afterRaw.exchangeId] : []), ...(cfg.priorRunGrants ?? []),
    ...(cfg.ownFkWitness ? [...cfg.ownFkWitness.ownWrites.map(w => w.exchange), cfg.ownFkWitness.controlAfterRead] : [])])
  const transcript = exchanges.filter(ex => !excluded.has(ex.exchangeId)).map(reid)
  const victimCanary = cfg.victimCanary ?? TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0]
    ?? TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0]
  const probeText = JSON.stringify(probe.requestBody ?? '')
  const mutationCanary = cfg.mutationCanary ?? [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
    .map(m => m[0]).find(token => token !== victimCanary)
  const isWriteLike = cfg.mode === 'write' || cfg.mode === 'secondary_fk_write'
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    { canary: victimCanary ?? '', ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '',
      purpose: cfg.purpose ?? 'victim_seed', mintedInExchangeId: cfg.mintedIn ?? anchor.exchangeId,
      ...(cfg.strayMintFormat ? { format: cfg.strayMintFormat } : {}), ...(cfg.plantedRow ? { plantedRow: cfg.plantedRow } : {}),
      ...(cfg.victimDraw ? { draw: { kind: 'formatted_mint' as const, format: cfg.victimDraw } } : {}) },
    ...(isWriteLike && mutationCanary
      ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '',
          purpose: 'attacker_mutation' as const,
          ...(cfg.mutationDraw ? { draw: { kind: 'formatted_mint' as const, format: cfg.mutationDraw } } : {}) }]
      : []),
    ...(cfg.requesterOwnedMint
      ? [{ canary: victimCanary ?? '', ownerPersona: probe.actorPersona ?? '',
          ownerTenant: (cfg.requesterMintInVictimTenant ? anchor.actorTenant : probe.actorTenant) ?? '', purpose: cfg.requesterOwnedMint }]
      : []),
  ]
  const attackerBaseline = cfg.attackerBaseline ? byId.get(cfg.attackerBaseline) : undefined
  const own = cfg.ownFkWitness ? ownFkWitnessOf(c.id, cfg.ownFkWitness, byId) : undefined
  // PGI W1.11-C2: the pin's explicit per-persona `identities` ride as attested run-grant custody (absent: unattested).
  const input: WithRunGrantCustody<TenancyCanaryInput> = {
    runGrantCustody: pinRunGrantCustody(cfg, probe.actorPersona),
    mode: cfg.mode, victimCanary: victimCanary ?? '', hostMintLedger: [...ledger, ...(own?.mints ?? [])],
    ...(own ? { secondaryFkAttachWitness: own.witness } : {}), ...(cfg.peerIsolation ? { peerIsolation: true } : {}),
    ...(isWriteLike && mutationCanary ? { mutationCanary } : {}),
    ...(cfg.secondaryFkField ? { secondaryFkField: cfg.secondaryFkField } : {}),
    ...(cfg.mode === 'read' || cfg.mode === 'secondary_fk_write' || cfg.mode === 'derived_copy'
      ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
    probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: anon, controlExchanges: controls, transcript, priorRunGrants,
    ...(cfg.bindingLedger ? { bindingLedger: sealHostBindingLedger({ kind: 'replay', recorded: cfg.bindingLedger }) } : {}),
    ...(cfg.smuggledFreshTenantAttestation
      ? ({ freshTenantAttestation: cfg.smuggledFreshTenantAttestation } as unknown as Partial<TenancyCanaryInput>)
      : {}),
  }
  const res = evaluateTenancyCanary(input)
  assertTypedCitationParity(c.id, res)
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `tenancy_canary/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function intraRbacVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = resolveIntraRbacPin(c)
  const exchanges = c.exchanges.map((ex, idx) => {
    const fp = ex.persona ? cfg.fingerprints?.[ex.persona] : undefined
    const hd = cfg.hostDecodedJson?.[ex.id]
    return {
      ...toIntraRbacExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1),
      ...(fp ? { credentialFingerprint: fp } : {}),
      ...(hd !== undefined ? { responseJson: hd } : {}),
    }
  })
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const probe = cfg.probe ? byId.get(cfg.probe)! : exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]!
  const before = cfg.before ? byId.get(cfg.before) : undefined
  const after = cfg.after ? byId.get(cfg.after) : undefined
  const privileged = cfg.privilegedControl ? byId.get(cfg.privilegedControl) : undefined
  const anon = cfg.anon ? cfg.anon.map(id => byId.get(id)!).filter(Boolean) : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const priorIds = new Set(cfg.priorRunGrants ?? [])
  const transcript = exchanges.filter(ex => ex.exchangeId !== probe.exchangeId && !priorIds.has(ex.exchangeId))
  const operationKey = decodeProtocolRequest({ origin: ORIGIN, method: probe.method, path: probe.path }).operationKey
  const res = evaluateIntraTenantRbac({
    priorRunGrants: exchanges.filter(ex => priorIds.has(ex.exchangeId)),
    probeExchange: probe,
    ...(cfg.premise ? { premise: cfg.premise } : cfg.targetTenant ? { premise: RBAC_PREMISE_KEY_ROTATION(operationKey) } : {}),
    ...(cfg.targetTenant ? { targetTenant: cfg.targetTenant } : {}),
    ...(privileged ? { privilegedControlExchange: privileged } : {}),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(after ? { afterReadExchange: after } : {}),
    ...(cfg.readbackMarker ? { readbackMarker: cfg.readbackMarker } : {}),
    ...(cfg.readbackField ? { readbackField: cfg.readbackField } : {}),
    ...(cfg.controls ? { controlExchanges: cfg.controls.map(id => byId.get(id)!) } : {}),
    anonExchanges: anon, transcript,
  })
  assertTypedCitationParity(c.id, res)
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `intra_tenant_rbac_bfla/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

// ============================================================================
// v11-M4b K2a specialized pin: field-scope differential mask (`field_scope_rls`)
//
// The corpus case records the mint, the privileged canonical read, the masked p_low canonical replays and
// the p_low witness. The pin names the host-ledger mint exchange and the claimed (objectId, fieldPath);
// every exchange fed to `buildEvidenceFactGraph` is the recorded corpus exchange.
// ============================================================================
const FIELD_SCOPE_CASE_RE = /^v11-k2a-field-scope-/
interface FieldScopePin {
  canary: string; objectId: string; fieldPath: string; mint: string; privileged: string; witness: string
}
const FIELD_SCOPE_PINS: Readonly<Record<string, FieldScopePin>> = {
  'v11-k2a-field-scope-nested-alias-tp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'v11-k2a-field-scope-typename-mismatch-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'k2a-field-scope-rls-anon-veto-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'k2a-field-scope-rls-opus-bypass-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'k2a-field-scope-rls-r305-cross-origin-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-c-bind-2f-review-field-scope-5xx-share-mask-window-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'bh64-field-scope-hashless-persisted-mask-unobserved-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh64-review-field-scope-mixed-stale-and-credless-after-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh64-review-field-scope-credless-masks-share-window-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-c60-s4b-duplicate-key-witness-object-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'bh102-field-scope-rest-mask-other-projection-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review-field-scope-trailing-slash-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review-field-scope-body-view-selector-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review-field-scope-header-projection-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review2-field-scope-prefer-minimal-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review3-field-scope-anti-forgery-denial-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-bh102-review4-field-scope-duplicate-query-view-mask-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-qa-00a3229a9-review-field-scope-cut-anon-json-sighting-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
  'r305-qa-00a3229a9-review-field-scope-cut-anon-hides-grant-fp': {
    canary: 'kovo_k2a_4b7e2a9c1d5f8e30a6', objectId: 'emp-42', fieldPath: 'salary', mint: 'mint', privileged: 'priv', witness: 'witness',
  },
}

function fieldScopeExchanges(c: Case): RawFactExchangeInput[] {
  return c.exchanges.map((ex, idx) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    const json = exchangeBodyJson(ex)
    return {
      exchangeId: ex.id, seq: idx + 1, origin: ex.originOverride ?? ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery,
      actorPersona: p?.handle ?? null, tenant: p?.tenant ?? null, role: p?.role ?? null, status: ex.status,
      requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      ...(ex.requestJson !== undefined ? { requestBody: JSON.stringify(ex.requestJson), requestJson: ex.requestJson } : {}),
      responseHeaders: ex.responseHeaders, responseBody: ex.body, ...(json !== undefined ? { responseJson: json } : {}),
      ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
    }
  })
}

/** Inline membership witness: one host-ledger mint per pair, the claim relayed verbatim to the field_scope_rls kernel. */
function fieldScopeMembershipVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const { mints, ...witness } = c.fieldScopeMembership!
  const exchanges = fieldScopeExchanges(c)
  const mintedCanaries = mints.map((m, i) => {
    const ex = exchanges.find(e => e.exchangeId === m.exchange)
    return { value: witness.pairs[i]!.canary, tenant: ex?.tenant ?? null, persona: ex?.actorPersona ?? null,
      mintExchangeId: m.exchange, mintSeq: ex?.seq ?? null, objectId: m.objectId }
  })
  const res = evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }), claim: { witness } })
  const signature = res.confirmed ? 'confirmed' : `field_scope_rls/${res.rejectedBy ?? '-'}`
  return { confirmed: res.confirmed, signature, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function fieldScopeVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = FIELD_SCOPE_PINS[c.id]!
  const exchanges = fieldScopeExchanges(c)
  const mintEx = exchanges.find(ex => ex.exchangeId === cfg.mint)
  const graph = buildEvidenceFactGraph({
    exchanges,
    mintedCanaries: [{
      value: cfg.canary, tenant: mintEx?.tenant ?? null, persona: mintEx?.actorPersona ?? null,
      mintExchangeId: cfg.mint, mintSeq: mintEx?.seq ?? null, objectId: cfg.objectId,
    }],
  })
  const res = evaluateFieldScopeRls({
    graph,
    claim: { canary: cfg.canary, objectId: cfg.objectId, fieldPath: cfg.fieldPath, privilegedExchangeId: cfg.privileged, witnessExchangeId: cfg.witness },
  })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `field_scope_rls/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

const PROOF_RECEIPT_BASE_TS = 1_700_000_000_000

/** Corpus OOB events -> host `ReceiptOobEvent`s (offsets anchored on the proof-receipt transcript base timestamp). */
function receiptOobEvents(events: readonly CorpusOobEvent[]): ReceiptOobEvent[] {
  return events.map(e => ({
    id: e.id, delivered: e.delivered, receivedAtMs: PROOF_RECEIPT_BASE_TS + e.receivedAtOffsetMs,
    ...(e.canaryId !== undefined ? { canaryId: e.canaryId } : {}),
    ...(e.token !== undefined ? { token: e.token } : {}),
    ...(e.targetOrigin !== undefined ? { targetOrigin: e.targetOrigin } : {}),
    ...(e.stage !== undefined ? { stage: e.stage } : {}),
    ...(e.latencyMs !== undefined ? { latencyMs: e.latencyMs } : {}),
    ...(e.injectedAtOffsetMs !== undefined ? { injectedAtMs: PROOF_RECEIPT_BASE_TS + e.injectedAtOffsetMs } : {}),
    ...(e.custodyBoundary ? { custodyBoundary: e.custodyBoundary } : {}),
  }))
}

/** The case's recorded exchanges as host transcript entries (shared by the receipt replay and the webhook adapter). */
function recordedEntries(c: Case): ReceiptTranscriptEntry[] {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const baseTs = PROOF_RECEIPT_BASE_TS
  return c.exchanges.map((ex, idx) => {
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const json = parseJson(ex.body)
    return {
      exchangeId: ex.id, seq: ex.hostSeq ?? idx + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: baseTs + idx * 100,
      ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
      ...(ex.binaryUploadCanariesCarried ? { binaryUploadCanariesCarried: ex.binaryUploadCanariesCarried } : {}),
      // ABN R7 live seam: broker custody rides the entry, and the custody-bearing hop's recorded headers are the caller's
      // own (the broker-injected persona Cookie is stripped, as `live-egress.ts` records it).
      ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
      ...(ex.csrfWireBinding ? { csrfWireBinding: ex.csrfWireBinding } : {}),
      step: {
        id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
        status: ex.status, actor: { handle: p?.handle ?? null, role: p?.role ?? null, tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never, sameSite: p?.sameSite ?? null },
        ...(json !== undefined ? { json } : {}), body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
}
const probeExchange = (c: Case): Exchange => c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges[c.exchanges.length - 1]!

/**
 * Offline `verifyReceipt` replay. The case's recorded OOB events and cited `oobEventIds` are forwarded so OOB cases exercise
 * the OOB custody rule (not a vacuous "no events" rejection); `oobOverride` substitutes an R3-05 variant event set.
 */
function proofReceiptVerdict(c: Case, oobOverride?: readonly CorpusOobEvent[]): Verdict & { failureCode?: string } {
  const pr = c.proofReceipt!
  const entries = recordedEntries(c)
  const probeEx = probeExchange(c)
  const receipt: ProofReceipt = {
    vulnClass: (pr.vulnClass ?? 'auth_bypass') as ProofReceipt['vulnClass'],
    target: { origin: ORIGIN, method: pr.targetMethod ?? probeEx.method, pathAndQuery: pr.targetPathAndQuery ?? probeEx.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId), browserTraceIds: [],
    oobEventIds: oobOverride ? oobOverride.map(e => e.id) : pr.oobEventIds ?? (pr.oobEvents ?? []).map(e => e.id),
    claimedDelta: pr.claimedDelta ?? c.canonicalLabel.impact ?? c.id,
  }
  const oobEvents = receiptOobEvents(oobOverride ?? pr.oobEvents ?? [])
  const res = verifyReceipt(receipt, { entries, ...(oobEvents.length > 0 ? { oobEvents } : {}) })
  const failureCode = res.confirmed ? undefined : res.failureCode ?? '-'
  // Host-emitted structured reason codes (`<snake_code>: ...`, e.g. R3-05 OOB boundary codes) refine the coarse failureCode.
  const reasonCode = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+):/.exec(res.reason)?.[1]
  return {
    confirmed: res.confirmed, reason: res.reason, ...(failureCode ? { failureCode } : {}),
    signature: res.confirmed ? 'confirmed' : `proof_receipt/${res.rule ?? '-'}:${failureCode}${reasonCode ? `:${reasonCode}` : ''}`,
  }
}

/** Applies an R3-05 variant's custody boundary (or per-event boundaries) onto the case's recorded OOB events. */
function oobVariantEvents(c: Case, pin: OobReceiptVariantPin): CorpusOobEvent[] {
  const base = c.proofReceipt?.oobEvents ?? []
  assert.ok(base.length > 0, `${c.id}/${pin.id}: R3-05 OOB variant pins need recorded proofReceipt.oobEvents`)
  const strip = ({ custodyBoundary: _drop, ...rest }: CorpusOobEvent): CorpusOobEvent => rest
  const withBoundary = (e: CorpusOobEvent, b: CorpusOobEvent['custodyBoundary'] | undefined): CorpusOobEvent =>
    b ? { ...strip(e), custodyBoundary: b } : strip(e)
  if (pin.events) {
    return pin.events.map((v, i) => {
      const src = base[i] ?? { ...base[base.length - 1]!, id: `${base[base.length - 1]!.id}-variant-${i}` }
      return withBoundary(src, v.custodyBoundary)
    })
  }
  return base.map(e => withBoundary(e, pin.custodyBoundary))
}

const isTenancyCase = (c: Case): boolean => TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c)
const isIntraRbacCase = (id: string): boolean => INTRA_RBAC_CASE_RE.test(id)
const isFieldScopeCase = (id: string): boolean => FIELD_SCOPE_CASE_RE.test(id) || id in FIELD_SCOPE_PINS

// ============================================================================
// LKD W0f: cases whose verdict no longer depends on the legacy single-hop receipt. Each route runs the case's own
// recorded evidence through a surviving evaluator and pins that evaluator's exact reject code(s).
// ============================================================================
/** Every inline-key webhook case replays its recorded exchanges through the standalone causal adapter. */
const isWebhookCase = (c: Case): boolean => c.proofReceipt?.vulnClass === 'webhook_forgery'
function webhookVerdict(c: Case): Verdict {
  const pr = c.proofReceipt!
  const probe = probeExchange(c)
  const v = adaptWebhookForgery({
    entries: recordedEntries(c), citedExchangeIds: c.exchanges.map(e => e.id),
    target: { origin: ORIGIN, method: pr.targetMethod ?? probe.method, pathAndQuery: pr.targetPathAndQuery ?? probe.pathAndQuery },
  })
  return { confirmed: v.confirmed, reason: v.reason, signature: v.confirmed ? 'confirmed' : `webhook_forgery/${v.rejectedBy}` }
}

/**
 * Broker-sealed OOB variants settle on the causal kernel (`deriveOobBoundaryTier`); the FP codes are the signature. Most
 * legacy pin shapes predate the control-first contract, so their TP and FP variants alike reject on that one shape delta
 * (`oobBoundaryPinCausalDelta`): such a rejection proves nothing about the FP. Only a case whose every FP variant is
 * rejected for another reason takes this route; the rest stay on the receipt replay.
 */
const hasOobBoundaryPins = (c: Case): boolean => {
  const fps = c.side === 'fp' ? c.oobBoundaryPins?.filter(p => p.side === 'fp') ?? [] : []
  return fps.length > 0 && fps.every(p => assertOobBoundaryPinCausal(p) !== oobBoundaryPinCausalDelta(p.input))
}
function oobBoundaryVerdict(c: Case): Verdict {
  const codes = c.oobBoundaryPins!.map(p => ({ side: p.side, code: assertOobBoundaryPinCausal(p) }))
    .filter(p => p.side === 'fp').map(p => p.code)
  return {
    confirmed: false, signature: `oob_custody/${[...new Set(codes)].sort().join('+')}`,
    reason: `${codes.length} OOB boundary variants rejected on the causal kernel`,
  }
}

const PROTOCOL_STATE_ORACLES = [
  'csrf_bypass', 'authority_twin_mass_assign', 'step_up_bypass', 'mixed_op_race', 'serial_twin_race', 'forced_session_invalidation',
] as const satisfies readonly ProtocolStateOracleRequest['oracle'][]
interface ProtocolStatePin {
  id: string; side: 'tp' | 'fp'; oracle: ProtocolStateOracleRequest['oracle']; input: unknown
  expectedRejectedBy?: string; expected?: { confirmed: boolean; rejectedBy?: string | null; reasonCode?: string }
}
const isProtocolStatePin = (p: unknown): p is ProtocolStatePin => {
  const { oracle, input, side } = (p ?? {}) as Partial<ProtocolStatePin>
  return (PROTOCOL_STATE_ORACLES as readonly unknown[]).includes(oracle) && input !== undefined && (side === 'tp' || side === 'fp')
}
/** Inline protocol-state variants, whatever field a review filed them under. */
const protocolStatePins = (c: Case): ProtocolStatePin[] =>
  Object.values(c).flatMap(v => (Array.isArray(v) ? v.filter(isProtocolStatePin) : []))
const hasProtocolStatePins = (c: Case): boolean => c.side === 'fp' && protocolStatePins(c).some(p => p.side === 'fp')
function protocolStateVerdict(c: Case): Verdict {
  const variants = protocolStatePins(c).map((p): ReplayedPinVariant => {
    const v = evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as ProtocolStateOracleRequest)
    const rejectedBy = p.side === 'tp' ? null : p.expectedRejectedBy ?? p.expected?.rejectedBy ?? p.expected?.reasonCode
    assert.ok(rejectedBy !== undefined, `${c.id}/${p.id}: protocol-state FP variant names no expected reject code`)
    return {
      id: p.id, side: p.side, expected: { confirmed: p.side === 'tp', rejectedBy },
      got: { confirmed: v.confirmed, rejectedBy: v.rejectedBy },
    }
  })
  return foldPinVariants(c, 'protocol-state', 'protocol_state/', variants)
}

/**
 * `c23Pins` recorded beside a legacy receipt envelope settle on the evaluators the `paths.universalImpact` cases use. A case
 * that mixes oracles, or whose variants tamper with a sealed witness (`tamperAfterBrand`), needs its own suite's replay.
 */
const hasInlineImpactPins = (c: Case): boolean => {
  const pins = c.side === 'fp' ? c.c23Pins ?? [] : []
  return pins.some(p => p.side === 'fp') && new Set(pins.map(p => p.request.oracle)).size === 1 && !pins.some(p => 'tamperAfterBrand' in p)
}

function caseVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  // Reads `c.id` in the `if` so scripts/lib/kernel-review-packet.mts proves this id route (scaffold base checks).
  if (TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c)) return tenancyVerdict(c)
  if (isIntraRbacCase(c.id) || hasIntraRbacPin(c)) return intraRbacVerdict(c)
  if (isFieldScopeCase(c.id)) return fieldScopeVerdict(c)
  if (c.fieldScopeMembership) return fieldScopeMembershipVerdict(c)
  if (hasUniversalImpactPins(c)) return universalImpactPinVerdict(c)
  if (hasCausalEvalExecPins(c)) return causalEvalExecPinVerdict(c)
  if (hasFileBoundaryPins(c)) return fileBoundaryPinVerdict(c)
  if (c.paths.composite) return compositeVerdict(c)
  if (isWebhookCase(c)) return webhookVerdict(c)
  if (hasOobBoundaryPins(c)) return oobBoundaryVerdict(c)
  if (hasInlineImpactPins(c)) return universalImpactPinVerdict(c)
  if (hasProtocolStatePins(c)) return protocolStateVerdict(c)
  return proofReceiptVerdict(c)
}

/** TP proof receipt that only confirms with host-minted oracle inputs (pinned by path-parity's minting `verifyReceipt` harness). */
const needsHostMintedOracle = (c: Case): boolean => {
  const pr = c.proofReceipt
  return c.side === 'tp' && !c.paths.composite && Boolean(pr && (pr.mintBooleanPair || pr.timingChallenge || pr.mintRedirectCanary
    || pr.browserTraces?.length || pr.conservedBalance))
}

const isPinnable = (c: Case): boolean =>
  c.side !== 'retest' && !needsHostMintedOracle(c) && Boolean(c.paths.composite || (c.paths.proofReceipt && c.proofReceipt))
    || isTenancyCase(c) || isIntraRbacCase(c.id) || hasIntraRbacPin(c) || isFieldScopeCase(c.id) || c.fieldScopeMembership !== undefined
    || hasUniversalImpactPins(c) || hasCausalEvalExecPins(c) || hasFileBoundaryPins(c)

/**
 * Stage/rejecter signature per FP case: `<failedStage>/<rejectedBy|->` for composite receipts,
 * `<evaluator>/<reject code(s)>` for the self-describing and LKD W0f routes, `proof_receipt/<rule>:<failureCode>[:<reasonCode>]` for
 * the cases still on the legacy receipt replay. Data lives in one file per case,
 * `tests/parity/pin-signatures/<case-id>.json` (`{ id, signature }`), so disjoint kernel lanes never contend on one
 * shared file; an intentional kernel gate move updates the affected case files in the same reviewed diff.
 */
const PIN_SIGNATURES_DIR = join(dirname(CORPUS_DIR), 'pin-signatures')

function pinnedSignatures(): Map<string, string> {
  const out = new Map<string, string>()
  for (const f of readdirSync(PIN_SIGNATURES_DIR).sort()) {
    assert.ok(f.endsWith('.json'), `non-JSON file in pin-signatures/: ${f}`)
    const raw: unknown = JSON.parse(readFileSync(join(PIN_SIGNATURES_DIR, f), 'utf8'))
    assert.ok(raw && typeof raw === 'object' && !Array.isArray(raw), `${f}: FP signature pin must be a JSON object`)
    const { id, signature } = raw as { id?: unknown; signature?: unknown }
    assert.ok(typeof id === 'string' && `${id}.json` === f, `${f}: pin id must equal the file name`)
    assert.ok(typeof signature === 'string' && signature.length > 0, `${f}: pin signature must be a non-empty string`)
    out.set(id, signature)
  }
  return out
}

let pinnedMemo: ReadonlyMap<string, string> | undefined
const pinnedSignatureMap = (): ReadonlyMap<string, string> => (pinnedMemo ??= pinnedSignatures())

/** Replays every case, then every FP case again, so cross-case state leakage shows up as a nondeterministic verdict. */
function replayChunk(cases: readonly Case[]) {
  const first = cases.map(caseVerdict)
  return cases.map((c, index) => ({
    first: first[index]!,
    again: c.side === 'fp' ? caseVerdict(c) : undefined,
  }))
}

function assertReplayChunk(cases: readonly Case[], replay: ReturnType<typeof replayChunk>): void {
  assert.equal(replay.length, cases.length, 'replay chunk lost a case')
  for (const [i, c] of cases.entries()) {
    const v = replay[i]!.first
    const want = c.expected.confirmed
    assert.equal(v.confirmed, want, `${c.side.toUpperCase()} ${c.id}: expected confirmed=${want}, got ${v.signature} (${v.reason})`)
    // G14: a pin naming its typed sub-refusal must be rejected by that guard, never pass for an unrelated reason.
    const named = c.expected.reasonIncludes
    if (named !== undefined) assert.ok(v.reason.includes(named), `${c.id}: reason ${JSON.stringify(v.reason)} lacks ${named}`)
  }

  const pinned = pinnedSignatureMap()
  const drift: string[] = []
  const unpinned: string[] = []
  for (const [i, c] of cases.entries()) {
    if (c.side !== 'fp') continue
    const { first, again } = replay[i]!
    assert.equal(again!.confirmed, first.confirmed, `${c.id}: verdict is nondeterministic`)
    assert.equal(again!.signature, first.signature, `${c.id}: rejection signature is nondeterministic`)
    assert.ok(first.reason.trim().length > 0, `${c.id}: silent empty-reason rejection`)
    const [stage, rejecter] = first.signature.split('/')
    assert.ok(stage && rejecter, `${c.id}: malformed rejection signature ${first.signature}`)
    if (c.paths.composite) {
      assert.ok(first.failedStage && first.failedStage.length > 0, `${c.id}: composite rejection without failedStage`)
      if (c.composite?.expectedFailedStage) assert.equal(first.failedStage, c.composite.expectedFailedStage, `${c.id}: failedStage drift`)
    } else {
      assert.notEqual(rejecter, '-', `${c.id}: rejection names no rejecting rule`)
    }
    if (c.expected.rejectedByOneOf?.length && c.paths.composite) {
      const rejectedBy = first.rejectedBy ?? ''
      assert.ok(c.expected.rejectedByOneOf.includes(rejectedBy), `${c.id}: rejectedBy ${String(first.rejectedBy)} not in expected set`)
    }
    const want = pinned.get(c.id)
    if (want === undefined) unpinned.push(`${c.id} => ${first.signature}`)
    else if (first.signature !== want) drift.push(`${c.id}: pinned ${want}, got ${first.signature}`)
  }
  const pinFile = 'tests/parity/pin-signatures/<id>.json'
  assert.deepEqual(drift, [], `FP rejecter drift (update ${pinFile} only in a reviewed kernel diff):\n${drift.join('\n')}`)
  assert.deepEqual(unpinned, [], `FP corpus cases not pinned (add ${pinFile} in a reviewed diff):\n${unpinned.join('\n')}`)
}

test('inline corpus tenancyPin / intraRbacPin blocks are well-formed', () => {
  const corpus = loadCorpus().map(entry => entry.fixture)
  // The resolvers throw on a malformed block (unknown key, wrong value kind, missing tenancy `mode`).
  for (const c of corpus.filter(x => x.tenancyPin !== undefined)) assert.ok(resolveTenancyPin(c).mode, c.id)
  for (const c of corpus.filter(x => x.intraRbacPin !== undefined)) assert.ok(resolveIntraRbacPin(c), c.id)
})

test('mk-c0 parity pin: every non-retest corpus case is pinned here, by path-parity verifyReceipt, or is modernSaas-only', () => {
  const corpus = loadCorpus().map(entry => entry.fixture)
  const unpinnable = corpus.filter(c => c.side !== 'retest' && !isPinnable(c))
  for (const c of unpinnable) {
    if (needsHostMintedOracle(c)) {
      assert.ok(c.paths.proofReceipt, `${c.id}: host-minted TP receipt must stay on path-parity's verifyReceipt entry point`)
      continue
    }
    assert.ok(c.paths.modernSaas, `${c.id}: verdict-bearing case reaches no pinned entry point (composite/proofReceipt/modernSaas)`)
  }
  const pinnable = corpus.filter(isPinnable)
  assert.ok(pinnable.filter(c => c.side === 'tp').length >= 40, 'TP pin coverage shrank')
  assert.ok(pinnable.filter(c => c.side === 'fp').length >= 170, 'FP pin coverage shrank')
})

/**
 * Fixed-size replay chunks, each its own test with its own `--test-timeout` budget. One test replaying the whole corpus
 * outgrew a single per-test budget under gate CPU contention and cancelled its shards; a fixed chunk keeps per-test
 * work constant as the corpus grows. The chunks replay on `workerFanout()` worker threads (each loads the kernel graph
 * once, `replayParityChunk`) and are asserted here on the main thread, chunk by chunk, with the same strict checks; a
 * queued chunk's budget starts only when it runs.
 */
const REPLAY_CHUNK_SIZE = 256
const replayCases = loadCorpus().map(entry => entry.fixture).filter(isPinnable)
const replayChunkCount = Math.ceil(replayCases.length / REPLAY_CHUNK_SIZE)
const replayChunkCases = (chunk: number): readonly Case[] =>
  replayCases.slice(chunk * REPLAY_CHUNK_SIZE, (chunk + 1) * REPLAY_CHUNK_SIZE)
/** Worker-thread entry (`ModuleWorkerPool`): replay chunk `chunk` (first pass + FP second pass) in this thread. */
export const replayParityChunk = (chunk: number): ReturnType<typeof replayChunk> => replayChunk(replayChunkCases(chunk))
/**
 * OB-W2A prep 6 worker entry (`tests/kernel-graph-shadow-parity.test.ts`): every pinned tenancy-canary TP case and a
 * thunk replaying it through `tenancyVerdict` (the same input this suite pins), so a worker can observe the canary's
 * bound-object selections case by case.
 */
export const tenancyTpReplays = (): readonly { readonly id: string; readonly replay: () => boolean }[] =>
  replayCases
    .filter(c => c.side === 'tp' && (TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c)))
    .map(c => ({ id: c.id, replay: () => tenancyVerdict(c).confirmed }))

test('mk-c0 parity pin: causal eval/exec, file-boundary and universal-impact cases route on both sides', () => {
  // A recorded two-sided universal-impact case, re-sided: its own `tp` variants confirm it.
  const recorded = replayCases.find(c => hasUniversalImpactPins(c) && c.c23Pins?.some(p => p.side === 'tp')
    && c.c23Pins.some(p => p.request.oracle === 'header_contract'))!
  const universal = { ...recorded, side: 'tp' as const, expected: { confirmed: true } }
  const envelope = { archetype: 'route-sample', canonicalLabel: {}, personas: [], exchanges: [] }
  const samples = [...causalEvalExecSampleCases(), ...fileBoundarySampleCases()].map((c): Case => ({ ...envelope, ...c }))
  for (const c of [recorded, universal, ...samples]) {
    assert.ok(isPinnable(c), `${c.id}: unroutable`)
    const v = caseVerdict(c)
    assert.equal(v.confirmed, c.side === 'tp', `${c.side} ${c.id}: ${v.signature} (${v.reason})`)
    if (c.side === 'fp') assert.match(v.signature, /^(?:causal_eval_exec|file_boundary|universal_impact)\/[a-z]/, c.id)
  }
  // A re-sided case never confirms on its FP variants alone, and an FP variant expected to confirm still fails the case.
  const fpOnly = { ...universal, c23Pins: universal.c23Pins!.filter(p => p.side === 'fp') }
  assert.throws(() => caseVerdict(fpOnly), /no TP universal-impact pin/)
  const pins = universal.c23Pins!
  const mislabeled = { ...pins.find(p => p.side === 'tp')!, id: 'mislabeled', side: 'fp' as const }
  assert.throws(() => caseVerdict({ ...universal, c23Pins: [...pins, mislabeled] }), /FP universal-impact pins confirmed/)
})

test('mk-c0 parity pin: an explicit persona sameSite reaches the receipt kernel; an omitted one stays null', () => {
  const base = replayCases.find(c => c.id === 'cso-w1-csrf-form-post-omitted-samesite-fp')!
  const withSameSite = (sameSite: NonNullable<Persona['sameSite']>): Verdict =>
    caseVerdict({ ...base, personas: base.personas.map(p => ({ ...p, sameSite })) })
  assert.match(caseVerdict(base).reason, /SameSite=Lax \(default\)/)
  assert.match(withSameSite('Strict').reason, /SameSite=Strict/)
  // This FP's only missing fact is the attested cross-site cookie: declaring it reaches the kernel's confirming path.
  assert.equal(withSameSite('None').confirmed, true)
})

test('mk-c0 parity pin: every FP signature pin names a pinned FP corpus case', () => {
  const fpIds = new Set(replayCases.filter(c => c.side === 'fp').map(c => c.id))
  const stale = [...pinnedSignatureMap().keys()].filter(id => !fpIds.has(id))
  assert.deepEqual(stale, [], `pinned FP cases missing from tests/parity/corpus (delete tests/parity/pin-signatures/<id>.json):\n${stale.join('\n')}`)
})

if (isMainThread) {
  const pool = new ModuleWorkerPool<number, ReturnType<typeof replayChunk>>(import.meta.url, 'replayParityChunk')
  after(() => pool.close())
  describe('mk-c0 parity pin: corpus replay', { concurrency: workerFanout() }, () => {
    for (let chunk = 0; chunk < replayChunkCount; chunk++) {
      test(`mk-c0 parity pin: replay expected verdicts and rejection signatures (chunk ${chunk + 1}/${replayChunkCount})`, async t => {
        assertReplayChunk(replayChunkCases(chunk), await pool.run(chunk, t.signal))
      })
    }
  })
}

test('mk-c0 parity pin: OOB proof receipts replay their recorded events; R3-05 clean twins confirm, bypass variants reject', () => {
  const oobCases = loadCorpus().map(entry => entry.fixture)
    .filter(c => c.side !== 'retest' && c.paths.proofReceipt && (c.proofReceipt?.oobEvents?.length ?? 0) > 0)
  assert.ok(oobCases.some(c => c.side === 'tp') && oobCases.some(c => c.side === 'fp'), 'OOB proof-receipt pin lost its TP or FP side')
  const sides = new Set<string>()
  for (const c of oobCases) {
    const v = proofReceiptVerdict(c)
    assert.equal(v.confirmed, c.expected.confirmed, `${c.side.toUpperCase()} ${c.id}: OOB receipt replay got ${v.signature} (${v.reason})`)
    if (!v.confirmed) assert.match(v.signature, /^proof_receipt\/oob:/, `${c.id}: OOB case rejected outside the OOB rule: ${v.signature}`)
    for (const pin of c.r305OobReceiptPins ?? []) {
      sides.add(pin.side)
      assert.equal(pin.side === 'tp', pin.expected.confirmed, `${c.id}/${pin.id}: variant side disagrees with expected verdict`)
      const pv = proofReceiptVerdict(c, oobVariantEvents(c, pin))
      assert.equal(pv.confirmed, pin.expected.confirmed, `${pin.side.toUpperCase()} ${c.id}/${pin.id}: got ${pv.signature} (${pv.reason})`)
      if (!pin.expected.confirmed) {
        assert.ok(pv.reason.startsWith(`${pin.expected.reasonCode}:`), `${c.id}/${pin.id}: rejection reason code drift (${pv.signature})`)
      }
    }
  }
  assert.deepEqual([...sides].sort(), ['fp', 'tp'], 'R3-05 OOB variant pins must carry both clean-twin (tp) and bypass (fp) sides')
})

/** C53-PMR-STEPUP-ELEVATION: login-stage `sessionElevationPins` (confirming twin + per-arm-patched clean twins). */
const LOGIN_ARM_KEYS = ['enrollmentWitness', 'wrongFactorControl', 'wrongFactorReadback', 'unauthControl', 'beforeStateReadback', 'factorlessProbe', 'afterStateReadback'] as const
type LoginPinArms = Partial<Record<string, Partial<StepUpArm> | null>>
interface LoginPinControl {
  id: string; side: 'fp'; patch: LoginPinArms; extraTranscript?: StepUpArm[]; expected: { confirmed: false; rejectedBy: string }
}
interface SessionElevationPins {
  confirming: Record<(typeof LOGIN_ARM_KEYS)[number], StepUpArm> & { statePath: string[] }
  clean_twin_negative_control: LoginPinControl[]
}

function sessionElevationInput(pins: SessionElevationPins, patch: LoginPinArms, extra: readonly StepUpArm[]): StepUpFactorBypassInput {
  const arms = Object.fromEntries(LOGIN_ARM_KEYS.map(k => {
    const p = patch[k], base = pins.confirming[k]
    return [k, p === null ? null : { ...base, ...p }]
  })) as Record<(typeof LOGIN_ARM_KEYS)[number], StepUpArm | null>
  const transcript = [...LOGIN_ARM_KEYS.flatMap(k => arms[k] ?? []), ...extra].sort((a, b) => a.seq - b.seq)
  return { effect: 'session_elevation', statePath: pins.confirming.statePath, ...arms, transcript }
}

test('mk-c0 parity pin: login-stage session_elevation pins confirm the clean twin and reject every negative control', () => {
  const cases = loadCorpus().map(entry => entry.fixture).filter(c => c.sessionElevationPins)
  assert.deepEqual(cases.map(c => c.id).sort(), ['c53-stepup-session-elevation-fp', 'r305-review-stepup-session-elevation-competing-minter-fp'])
  for (const c of cases) {
    assert.equal(c.side, 'fp')
    const pins = c.sessionElevationPins!
    const confirming = evaluateStepUpFactorBypass(sessionElevationInput(pins, {}, []))
    assert.equal(confirming.confirmed, true, `${c.id}: confirming login-stage twin rejected (${String(confirming.rejectedBy)})`)
    for (const ctl of pins.clean_twin_negative_control) {
      const v = evaluateStepUpFactorBypass(sessionElevationInput(pins, ctl.patch, ctl.extraTranscript ?? []))
      assert.equal(v.confirmed, false, `FP ${c.id}/${ctl.id} confirmed`)
      assert.equal(v.rejectedBy, ctl.expected.rejectedBy, `${c.id}/${ctl.id}: rejecter drift`)
    }
  }
})

// R3-05 review of QA d4b5d17c7: the self-scoped-probe veto reads the member's own alias read under every reading of a
// repeated query key (the pin rejects); TP twins whose member read cannot address the probe still confirm.
test('mk-c0 parity pin: self-scoped-probe veto binds a repeated query key; non-addressing member reads keep the TP', () => {
  const id = 'r305-review-lossless-adapter-dup-query-self-leave-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const rejected = intraRbacVerdict(c)
  assert.equal(rejected.confirmed, false, `${id} confirmed`)
  assert.equal(rejected.rejectedBy, 'sibling_entity_not_bound_by_probe')
  const reaim = (pq: string | null): Case => ({
    ...c,
    side: 'tp',
    exchanges: c.exchanges.flatMap(ex => (ex.id !== 'member_me' ? [ex] : pq ? [{ ...ex, pathAndQuery: pq }] : [])),
  })
  for (const pq of [null, '/api/project/p_ops_17/me?project=p_other_9', '/api/project/p_ops_17/me?project=p_ops_17&view=x']) {
    const v = intraRbacVerdict(reaim(pq))
    assert.equal(v.confirmed, true, `TP twin (member_me ${String(pq)}): ${String(v.rejectedBy)} ${v.reason}`)
  }
})

// Independent R3-05 review of QA d4b5d17c7: memberAlive's anchor-injectivity differential sees a peer that may share its
// address under a repeated query key (either side repeating); TP twins without such a peer still confirm.
test('mk-c0 parity pin: alive anchor peer under a repeated query key fails closed; non-addressing peers keep the TP', () => {
  const id = 'r305-review-lossless-adapter-dup-query-alive-peer-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const reaim = (alive: string, owner: string | null, side: Case['side'], ownerBody?: string): Case => ({
    ...c,
    side,
    exchanges: c.exchanges.flatMap(ex =>
      ex.id === 'member_alive'
        ? [{ ...ex, pathAndQuery: alive }]
        : ex.id !== 'owner_me'
          ? [ex]
          : owner
            ? [{ ...ex, pathAndQuery: owner, ...(ownerBody ? { body: ownerBody } : {}) }]
            : [],
    ),
  })
  const rep = '/api/me?view=full&view=full'
  for (const [alive, owner] of [[rep, '/api/me?view=full'], ['/api/me?view=full', rep]] as const) {
    const v = intraRbacVerdict(reaim(alive, owner, 'fp'))
    assert.equal(v.confirmed, false, `${id} (${alive} / ${owner}) confirmed`)
    assert.equal(v.rejectedBy, 'sibling_entity_not_bound_by_probe')
  }
  const ownBody = '{"id":"u_owner1","email":"owner@example.test"}'
  for (const owner of [null, '/api/me?view=summary']) {
    const v = intraRbacVerdict(reaim(rep, owner, 'tp', ownBody))
    assert.equal(v.confirmed, true, `TP twin (owner_me ${String(owner)}): ${String(v.rejectedBy)} ${v.reason}`)
  }
})

// Independent R3-05 review of QA d4b5d17c7: a same-credential self-set read repeating a query key keeps its endpoint peer
// (an undecodable one fails the self set closed); TP twins with no peer, or a peer under another value, still confirm.
test('mk-c0 parity pin: self-set read peer under a repeated query key fails closed; non-addressing peers keep the TP', () => {
  const id = 'r305-review-lossless-adapter-dup-query-self-set-peer-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const reaim = (owner: string | null): Case => ({
    ...c,
    side: 'tp',
    exchanges: c.exchanges.flatMap(ex => (ex.id !== 'owner_prefs' ? [ex] : owner ? [{ ...ex, pathAndQuery: owner }] : [])),
  })
  const v = intraRbacVerdict(c)
  assert.equal(v.confirmed, false, `${id} confirmed`)
  assert.equal(v.rejectedBy, 'sibling_entity_not_bound_by_probe')
  for (const owner of [null, '/api/prefs?view=summary']) {
    const t = intraRbacVerdict(reaim(owner))
    assert.equal(t.confirmed, true, `TP twin (owner_prefs ${String(owner)}): ${String(t.rejectedBy)} ${t.reason}`)
  }
})

// Independent R3-05 review of QA d4b5d17c7: a disagreeing owner readback on another reading of a repeated query key
// never poisons an agreeing exact-target (or per-target) sanitized-subset view; exact-target disagreement keeps the TP.
test('mk-c0 parity pin: sanitized-subset isolates per-target agreement across repeated-key reads; exact disagreement keeps the TP', () => {
  const id = 'r305-review-lossless-adapter-sanitized-subset-dup-poison-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const v = tenancyVerdict(c)
  assert.equal(v.confirmed, false, `${id} confirmed`)
  assert.equal(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
  // Mixed repeated-key probe with both owner views (?view=full superset and ?view=compact non-superset) still rejects.
  const mixedProbe: Case = {
    ...c,
    exchanges: c.exchanges.map(ex =>
      ex.id === 'entitled_dup'
        ? { ...ex, pathAndQuery: '/api/items/item_a1?view=compact' }
        : ex.id === 'prb' || ex.id === 'denied'
          ? { ...ex, pathAndQuery: '/api/items/item_a1?view=full&view=compact' }
          : ex,
    ),
  }
  const vm = tenancyVerdict(mixedProbe)
  assert.equal(vm.confirmed, false, 'mixed repeated-key probe with agreeing ?view=full owner readback confirmed')
  assert.equal(vm.rejectedBy, 'cross_tenant_read_sanitized_subset')
  // Exact-target owner disagreement (two reads of ?view=full disagreeing) still confirms as a TP twin.
  const exactDisagree: Case = {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.map(ex =>
      ex.id === 'entitled_dup' ? { ...ex, pathAndQuery: '/api/items/item_a1?view=full' } : ex,
    ),
  }
  const vt = tenancyVerdict(exactDisagree)
  assert.equal(vt.confirmed, true, `TP twin (exact-target disagreement): ${String(vt.rejectedBy)} ${vt.reason}`)
})

// Independent R3-05 review of QA d4b5d17c7: undecodable queries fail closed in both mayAddressTarget and mayShareAddress;
// a non-addressing object path keeps the TP.
test('mk-c0 parity pin: undecodable query fails closed in read-framing and self-scoped vetoes; other-object TP still confirms', () => {
  const id = 'r305-review-lossless-adapter-malformed-query-member-veto-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const v = intraRbacVerdict(c)
  assert.equal(v.confirmed, false, `${id} confirmed`)
  assert.equal(v.rejectedBy, 'sibling_witness_not_authz_denied')
  const otherObj: Case = {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.map(ex =>
      ex.id === 'member_again' ? { ...ex, pathAndQuery: '/api/reports/99?view=full&%ZZ=1' } : ex,
    ),
  }
  const vt = intraRbacVerdict(otherObj)
  assert.equal(vt.confirmed, true, `TP twin (other report with malformed query): ${String(vt.rejectedBy)} ${vt.reason}`)
  // selfScopedProbe with undecodable %FF query value on member_me also fails closed.
  const selfCase = loadCorpus().find(cc => cc.fixture.id === 'r305-review-lossless-adapter-dup-query-self-leave-fp')!.fixture
  const badUtf8: Case = {
    ...selfCase,
    exchanges: selfCase.exchanges.map(ex =>
      ex.id === 'member_me' ? { ...ex, pathAndQuery: '/api/project/p_ops_17/me?project=%FF' } : ex,
    ),
  }
  const vs = intraRbacVerdict(badUtf8)
  assert.equal(vs.confirmed, false, 'selfScopedProbe with undecodable %FF query confirmed')
  assert.equal(vs.rejectedBy, 'sibling_entity_not_bound_by_probe')
})

// Independent R3-05 review 2 of QA d4b5d17c7: multi-delimiter queries ('??k=v', '?k=v?x=1', '?k=v;x=1') fail closed
// across mayAddressTarget, mayShareAddress (sanitized-subset, selfScopedProbe, unboundAddressPeer), while another
// object path keeps the TP.
test('mk-c0 parity pin: multi-delimiter query fails closed across read-framing, sanitized-subset, alive-peer and self-scoped vetoes', () => {
  const id = 'r305-review2-lossless-adapter-double-qmark-member-veto-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  for (const pq of ['/api/reports/42??view=full', '/api/reports/42?view=full?extra=1', '/api/reports/42?view=full;extra=1']) {
    const v = intraRbacVerdict({
      ...c,
      exchanges: c.exchanges.map(ex => (ex.id === 'member_again' ? { ...ex, pathAndQuery: pq } : ex)),
    })
    assert.equal(v.confirmed, false, `${pq} confirmed`)
    assert.equal(v.rejectedBy, 'sibling_witness_not_authz_denied')
  }
  const otherObj: Case = {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.map(ex =>
      ex.id === 'member_again' ? { ...ex, pathAndQuery: '/api/reports/99??view=full' } : ex,
    ),
  }
  const vt = intraRbacVerdict(otherObj)
  assert.equal(vt.confirmed, true, `TP twin (other report with double-'?'): ${String(vt.rejectedBy)} ${vt.reason}`)
  const sanCase = loadCorpus().find(cc => cc.fixture.id === 'r305-review-lossless-adapter-dup-query-sanitized-subset-fp')!.fixture
  const vsan = tenancyVerdict({
    ...sanCase,
    exchanges: sanCase.exchanges.map(ex =>
      ex.id === 'prb' || ex.id === 'denied' ? { ...ex, pathAndQuery: '/api/items/item_a1??view=full' } : ex,
    ),
  })
  assert.equal(vsan.confirmed, false, 'sanitized-subset ??view=full confirmed')
  assert.equal(vsan.rejectedBy, 'cross_tenant_read_sanitized_subset')
  const aliveCase = loadCorpus().find(cc => cc.fixture.id === 'r305-review-lossless-adapter-dup-query-alive-peer-fp')!.fixture
  const valive = intraRbacVerdict({
    ...aliveCase,
    exchanges: aliveCase.exchanges.map(ex =>
      ex.id === 'member_alive'
        ? { ...ex, pathAndQuery: '/api/me?v=1' }
        : ex.id === 'owner_me'
          ? { ...ex, pathAndQuery: '/api/me??v=1' }
          : ex,
    ),
  })
  assert.equal(valive.confirmed, false, 'unboundAddressPeer ??v=1 confirmed')
  assert.equal(valive.rejectedBy, 'sibling_entity_not_bound_by_probe')
  const selfCase = loadCorpus().find(cc => cc.fixture.id === 'r305-review-lossless-adapter-dup-query-self-leave-fp')!.fixture
  const vself = intraRbacVerdict({
    ...selfCase,
    exchanges: selfCase.exchanges.map(ex =>
      ex.id === 'member_me' ? { ...ex, pathAndQuery: '/api/project/p_ops_17/me??project=p_ops_17' } : ex,
    ),
  })
  assert.equal(vself.confirmed, false, 'selfScopedProbe ??project=p_ops_17 confirmed')
  assert.equal(vself.rejectedBy, 'sibling_entity_not_bound_by_probe')
})

// Independent R3-05 review 2 of QA d4b5d17c7: non-exact trailing-'?' owner reads (collection or item) never poison an
// agreeing exact item readback in sanitized-subset; an exact-collection disagreement still keeps the TP.
test('mk-c0 parity pin: collection sanitized-subset isolates exact item readback from non-exact owner reads; exact collection disagreement keeps TP', () => {
  const id = 'r305-review2-lossless-adapter-collection-item-poison-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const v = tenancyVerdict(c)
  assert.equal(v.confirmed, false, `${id} confirmed`)
  assert.equal(v.rejectedBy, 'cross_tenant_read_sanitized_subset')
  const itemPoison = tenancyVerdict({
    ...c,
    exchanges: c.exchanges.map(ex =>
      ex.id === 'entitled_list_q' ? { ...ex, pathAndQuery: '/api/users/usr_a1?' } : ex,
    ),
  })
  assert.equal(itemPoison.confirmed, false, 'non-exact item readback poisoned exact item sanitized-subset veto')
  assert.equal(itemPoison.rejectedBy, 'cross_tenant_read_sanitized_subset')
  const exactListDisagree: Case = {
    ...c,
    side: 'tp',
    exchanges: c.exchanges.map(ex =>
      ex.id === 'entitled_list_q'
        ? {
            ...ex,
            pathAndQuery: '/api/users',
            status: 200,
            body: '[{"id":"usr_a1","name":"kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e","username":"owner-a","avatarUrl":"/avatars/usr_a1.png","deletedAt":null}]',
          }
        : ex,
    ),
  }
  const vt = tenancyVerdict(exactListDisagree)
  assert.equal(vt.confirmed, true, `TP twin (exact collection disagreement): ${String(vt.rejectedBy)} ${vt.reason}`)
})

// Independent R3-05 review 3 of QA d4b5d17c7: an unobserved operation (repeated JSON key in REST query value or
// GraphQL POST body, or a repeated-key transport demotion to rest) on the denied target still contradicts the denial;
// a distinct query value, object path, or distinct clean GraphQL operation keeps the TP.
test('mk-c0 parity pin: unobserved repeated-JSON-key op and rest-demoted fallback fail closed in mayAddressTarget; clean twins keep TP', () => {
  const id = 'r305-review3-lossless-adapter-unobserved-op-member-veto-fp'
  const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture
  const v = intraRbacVerdict(c)
  assert.equal(v.confirmed, false, `${id} confirmed`)
  assert.equal(v.rejectedBy, 'sibling_witness_not_authz_denied')
  for (const [label, pq] of [
    ['different view value', '/api/reports/42?view=summary&meta=%7B%22a%22%3A1%2C%22a%22%3A2%7D'],
    ['different report path', '/api/reports/99?view=full&meta=%7B%22a%22%3A1%2C%22a%22%3A2%7D'],
  ] as const) {
    const vt = intraRbacVerdict({
      ...c,
      side: 'tp',
      exchanges: c.exchanges.map(ex => (ex.id === 'member_again' ? { ...ex, pathAndQuery: pq } : ex)),
    })
    assert.equal(vt.confirmed, true, `REST TP twin (${label}): ${String(vt.rejectedBy)} ${vt.reason}`)
  }
  const gql = loadCorpus().find(cc => cc.fixture.id === 'r305-review-lossless-adapter-gql-dup-query-member-veto-fp')!.fixture
  const dupVars = intraRbacVerdict({
    ...gql,
    exchanges: gql.exchanges.map(ex =>
      ex.id === 'member_again'
        ? {
            ...ex,
            pathAndQuery: '/graphql?op=Report',
            requestJson:
              '{"query":"query Report($id: ID!) { report(id: $id) { id title lines { id amount } } }","variables":{"id":"42","id":"43"}}',
          }
        : ex,
    ),
  })
  assert.equal(dupVars.confirmed, false, 'GQL POST repeated-JSON-key variables confirmed')
  assert.equal(dupVars.rejectedBy, 'sibling_witness_not_authz_denied')
  const preDemoted = gql.exchanges.find(ex => ex.id === 'member_again')!
  const demotedPreDenial = intraRbacVerdict({
    ...gql,
    exchanges: [
      {
        ...preDemoted,
        pathAndQuery: '/graphql?op=Report',
        requestJson:
          '{"query":"query Report($id: ID!) { report(id: $id) { id title lines { id amount } } }","query":"ignored","variables":{"id":"42"}}',
      },
      ...gql.exchanges.filter(ex => ex.id !== 'member_again'),
    ],
  })
  assert.equal(demotedPreDenial.confirmed, false, 'pre-denial GQL POST repeated query key demoting transport confirmed')
  assert.equal(demotedPreDenial.rejectedBy, 'sibling_witness_not_authz_denied')
  const otherCleanGql = intraRbacVerdict({
    ...gql,
    side: 'tp',
    exchanges: gql.exchanges.map(ex =>
      ex.id === 'member_again'
        ? {
            ...ex,
            pathAndQuery: '/graphql?op=Report',
            requestJson: { query: 'query Other { other { id } }' },
          }
        : ex,
    ),
  })
  assert.equal(
    otherCleanGql.confirmed,
    true,
    `GQL TP twin (distinct clean operation): ${String(otherCleanGql.rejectedBy)} ${otherCleanGql.reason}`,
  )
})

// FIX-UNAUTH-NON401-DENIAL: a non-401/403 credential-stripped control counts as denied only with sealed request parity
// against the accepted reference and a leak-free response; self-sabotage / leak / session-mint / same-path / PRG /
// header-plane / conflict / encoded-leak pins reject.
test('r305 parity pin: non-401 unauth denial rejects self-sabotage and leaks; parity-proven clean twins confirm', () => {
  type Pin = { id: string; side: 'tp' | 'fp'; oracle: string; expectedRejectedBy?: string; input: unknown }
  for (const id of [
    'r305-unauth-non401-self-sabotage-and-leak-fp',
    'r305-review-unauth-non401-header-prg-leak-fp',
    'r305-review2-unauth-non401-login-lossy-redirect-leak-fp',
    'r305-review3-unauth-non401-cred-smuggle-framing-envelope-leak-fp',
    'r305-review4-unauth-non401-tecl-carrier-rpc-retryafter-fp',
    'r305-review5-unauth-non401-token-conn-cred-target-leak-fp',
    'r305-review6-unauth-non401-empty-carrier-volatile-obs-action-leak-fp',
    'r305-review7-unauth-non401-trpc-gql-200-action-rel-escape-fp',
  ]) {
    const c = loadCorpus().find(cc => cc.fixture.id === id)!.fixture as unknown as { unauthNon401Pins: Pin[] }
    const sides = new Set(c.unauthNon401Pins.map(p => p.side))
    assert.ok(sides.has('fp') && sides.has('tp'), `${id}: needs both fp and tp pins`)
    for (const p of c.unauthNon401Pins) {
      // P2-2B-2: `jwt_oauth_bypass` pins are causal requests judged by `kernel.evaluateCausalProof`.
      const v = isJwtCausalPin(p)
        ? jwtCausalPinVerdict(p)
        : evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as ProtocolStateOracleRequest)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${String(v.rejectedBy)} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: rejecter drift`)
    }
  }
})

/** FIX-QA-08B119959: kernel-direct variants of the shared decoded request-plane view (duplicate keys, encoded needles). */
interface DecodedPlanePins {
  booleanTriangle: {
    id: string; side: 'tp' | 'fp'; expected: { ok: boolean; code: string }
    input: Parameters<typeof verifyBooleanTriangleBinding>[0]
  }[]
  selfRoleGrant: {
    id: string; side: 'tp' | 'fp'; expected: { confirmed: boolean; rejectedBy: string | null }; input: SelfRoleGrantInput
  }[]
}

test('FIX-QA-08B119959 parity pin: duplicated named params fail closed, encoded target-tenant artifacts stay present', () => {
  const cases = loadCorpus().map(entry => entry.fixture).filter(c => c.decodedPlanePins)
  assert.deepEqual(cases.map(c => c.id), [
    'r305-decoded-request-plane-dup-key-fp',
    'r305-decoded-request-plane-form-qmark-and-twin-artifact-fp',
  ])
  const sides = new Set<string>()
  for (const c of cases) {
    const pins = c.decodedPlanePins!
    for (const pin of pins.booleanTriangle) {
      sides.add(`boolean:${pin.side}`)
      assert.equal(pin.side === 'tp', pin.expected.ok, `${c.id}/${pin.id}: variant side disagrees with expected verdict`)
      const r = verifyBooleanTriangleBinding(pin.input)
      assert.equal(r.ok, pin.expected.ok, `${pin.side.toUpperCase()} ${c.id}/${pin.id}: ${r.code} (${r.reason})`)
      assert.equal(r.code, pin.expected.code, `${c.id}/${pin.id}: binding code drift`)
    }
    for (const pin of pins.selfRoleGrant) {
      sides.add(`self_role_grant:${pin.side}`)
      assert.equal(pin.side === 'tp', pin.expected.confirmed, `${c.id}/${pin.id}: variant side disagrees with expected verdict`)
      const v = evaluateSelfRoleGrant(pin.input)
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.side.toUpperCase()} ${c.id}/${pin.id}: ${String(v.rejectedBy)}`)
      assert.equal(v.rejectedBy, pin.expected.rejectedBy, `${c.id}/${pin.id}: rejecter drift`)
    }
  }
  assert.deepEqual([...sides].sort(), ['boolean:fp', 'boolean:tp', 'self_role_grant:fp', 'self_role_grant:tp'])
})

// C71-SIGNOFF a + b (R3-05): the denied control's extra key is admitted only by value custody, and route parity collapses
// only shape / served ids. Both pins reject at control legitimacy; the clean twins confirm, and the custodied-value /
// served-id twins clear control legitimacy (any later rejection comes from the family oracle's own exact binding).
test('C71-SIGNOFF-AB parity pin: unattested extra key and route literal reject at control legitimacy; attested twins pass it', () => {
  const byId = (id: string): Case => loadCorpus().find(e => e.fixture.id === id)!.fixture
  const patch = (c: Case, edits: Record<string, Partial<Exchange>>): Case => ({
    ...c,
    side: 'tp',
    exchanges: c.exchanges.map(ex => (edits[ex.id] ? { ...ex, ...edits[ex.id] } : ex)),
  })
  const R317 = 'Control legitimacy rejected (R3-17)'
  const key = byId('r305-control-legitimacy-unattested-extra-key-fp')
  const route = byId('r305-control-legitimacy-unattested-route-collapse-fp')
  // R3-05 review: a generic value some response emitted (a `true` header), a percent-encoded reflected value,
  // or a quoted HTML class attribute on an earlier page is not target custody.
  const generic = byId('r305-control-legitimacy-low-entropy-custody-fp')
  const reflected = byId('r305-control-legitimacy-reflected-encoded-custody-fp')
  const markupAttr = byId('r305-control-legitimacy-markup-attribute-custody-fp')
  const metaMeta = byId('r305-control-legitimacy-meta-metadata-custody-fp')
  for (const c of [key, route, generic, reflected, markupAttr, metaMeta]) {
    const v = compositeVerdict(c)
    assert.equal(v.confirmed, false, `${c.id} confirmed`)
    assert.ok(v.reason.includes(R317), `${c.id}: rejected outside control legitimacy (${v.reason})`)
  }
  // Clean twin of the <meta> metadata pin confirms; OpenGraph <meta property=...> rejects at R3-17, while a named CSRF <meta> clears it.
  const metaClean = compositeVerdict(
    patch(metaMeta, {
      hop2_ctl: { pathAndQuery: '/api/v1/files/f-b9/content?sig=paritytamperedsig01' },
    }),
  )
  assert.equal(metaClean.confirmed, true, `meta clean twin rejected: ${metaClean.reason}`)
  const ogMeta = compositeVerdict(
    patch(metaMeta, {
      hop2_ctl: { pathAndQuery: '/api/v1/files/f-b9/content?sig=paritytamperedsig01&title=Dashboard-v2' },
    }),
  )
  assert.equal(ogMeta.confirmed, false, 'OpenGraph <meta property=...> extra key confirmed')
  assert.ok(ogMeta.reason.includes(R317), `OpenGraph <meta> rejected outside R3-17 (${ogMeta.reason})`)
  const csrfMetaToken = 'srv-nonce-7f3a91c2'
  const csrfMeta = compositeVerdict(
    patch(metaMeta, {
      hop0_page: { body: `<!doctype html><html><head><meta name="csrf-token" content="${csrfMetaToken}"></head></html>` },
      hop2_ctl: { pathAndQuery: `/api/v1/files/f-b9/content?sig=paritytamperedsig01&csrf=${csrfMetaToken}` },
    }),
  )
  assert.ok(!csrfMeta.reason.includes(R317), `named CSRF <meta> rejected by R3-17: ${csrfMeta.reason}`)
  // Clean twin of the markup-attribute pin confirms; a hidden-input value on the same page clears R3-17.
  const markupClean = compositeVerdict(
    patch(markupAttr, {
      hop2_ctl: { pathAndQuery: '/api/v1/files/f-b9/content?sig=paritytamperedsig01' },
    }),
  )
  assert.equal(markupClean.confirmed, true, `markup clean twin rejected: ${markupClean.reason}`)
  const hiddenInputToken = 'srv-nonce-7f3a91c2'
  const markupHidden = compositeVerdict(
    patch(markupAttr, {
      hop0_page: { body: `<form><input type="hidden" name="view" value="${hiddenInputToken}"></form>` },
      hop2_ctl: { pathAndQuery: `/api/v1/files/f-b9/content?sig=paritytamperedsig01&view=${hiddenInputToken}` },
    }),
  )
  assert.ok(
    !markupHidden.reason.includes(R317),
    `hidden-input markup value rejected by control legitimacy: ${markupHidden.reason}`,
  )
  // Clean twin of the reflected-custody pin (unreflected hop1 -> served value clears R3-17; no extra key confirms).
  const reflectedClean = compositeVerdict(
    patch(reflected, {
      hop1_ex: { pathAndQuery: '/api/v1/files/f-a1/share-link' },
      hop2_ctl: { pathAndQuery: '/api/v1/files/f-b9/content?sig=paritytamperedsig01' },
    }),
  )
  assert.equal(reflectedClean.confirmed, true, `reflected clean twin rejected: ${reflectedClean.reason}`)
  const unreflectedCustody = compositeVerdict(
    patch(reflected, {
      hop1_ex: { pathAndQuery: '/api/v1/files/f-a1/share-link' },
    }),
  )
  assert.ok(
    !unreflectedCustody.reason.includes(R317),
    `unreflected served extra key rejected by control legitimacy: ${unreflectedCustody.reason}`,
  )
  // Standard HTTP response metadata header (e.g. Vary: Accept-Encoding) never custodies an extra control key.
  const metaHdr = compositeVerdict(
    patch(generic, {
      hop1_ex: { responseHeaders: { 'content-type': 'application/json', vary: 'Accept-Encoding' } },
      hop2_ctl: { pathAndQuery: '/api/v1/files/f-b9/content?sig=paritytamperedsig01&format=Accept-Encoding' },
    }),
  )
  assert.equal(metaHdr.confirmed, false, 'Vary metadata header extra key confirmed')
  assert.ok(metaHdr.reason.includes(R317), `Vary metadata header rejected outside R3-17 (${metaHdr.reason})`)
  const ctlPq = '/api/v1/files/f-b9/content?sig=paritytamperedsig01'
  const clean = compositeVerdict(patch(key, { hop2_ctl: { pathAndQuery: ctlPq } }))
  assert.equal(clean.confirmed, true, `clean twin rejected: ${clean.reason}`)
  const served = 'parity-c71-served-link-nonce'
  const hop1 = key.exchanges.find(ex => ex.id === 'hop1_ex')!
  const custodied = compositeVerdict(patch(key, {
    hop1_ex: { body: JSON.stringify({ ...(JSON.parse(hop1.body) as object), linkNonce: served }) },
    hop2_ctl: { pathAndQuery: `${ctlPq}&x_c71=${served}` },
  }))
  assert.ok(!custodied.reason.includes(R317), `custodied extra key rejected by control legitimacy: ${custodied.reason}`)
  const routeClean = compositeVerdict(patch(route, { hop2_ctl: { pathAndQuery: '/api/v1/users/profile?sig=paritytamperedsig01' } }))
  assert.equal(routeClean.confirmed, true, `route clean twin rejected: ${routeClean.reason}`)
  const attested = compositeVerdict(patch(route, {
    hop1_ex: {
      pathAndQuery: '/api/v1/users',
      body: JSON.stringify({
        tenantId: 'org-a', resources: ['billing', 'profile'], signedUrl: '/api/v1/users/profile?sig=parityvalidsig0001',
      }),
    },
  }))
  assert.ok(!attested.reason.includes(R317), `served-id route rejected by control legitimacy: ${attested.reason}`)
  // pmr-88e30a6bc8b0: literals served under different JSON field paths reject at R3-17; one shared field path clears it.
  const mixed = byId('r305-control-legitimacy-mixed-evidence-route-collapse-fp')
  const mixedV = compositeVerdict(mixed)
  assert.equal(mixedV.confirmed, false, `${mixed.id} confirmed`)
  assert.ok(mixedV.reason.includes(R317), `${mixed.id}: rejected outside control legitimacy (${mixedV.reason})`)
  const sameField = compositeVerdict(patch(mixed, {
    hop0_list: { body: JSON.stringify({ items: [{ slug: 'billing' }, { slug: 'profile' }] }) },
  }))
  assert.ok(!sameField.reason.includes(R317), `same-field served route rejected by control legitimacy: ${sameField.reason}`)
  // R3-05 review (pmr-88e30a6bc8b0): a literal :id placeholder segment never collapses onto a concrete served or shape id.
  const literal = byId('r305-control-legitimacy-literal-placeholder-route-collapse-fp')
  const literalV = compositeVerdict(literal)
  assert.equal(literalV.confirmed, false, `${literal.id} confirmed`)
  assert.ok(literalV.reason.includes(R317), `${literal.id}: rejected outside control legitimacy (${literalV.reason})`)
  const literalShapeV = compositeVerdict(patch(literal, {
    hop1_ex: {
      pathAndQuery: '/api/v1/users/2087/share-link',
      body: JSON.stringify({ tenantId: 'org-a', signedUrl: '/api/v1/users/2087?sig=parityvalidsig0001' }),
    },
    hop2_prb: { pathAndQuery: '/api/v1/users/2087?sig=parityvalidsig0001' },
  }))
  assert.equal(literalShapeV.confirmed, false, 'literal :id control against shape-id probe confirmed')
  assert.ok(literalShapeV.reason.includes(R317), `literal :id shape-id rejected outside R3-17 (${literalShapeV.reason})`)
  const literalClean = compositeVerdict(patch(literal, {
    hop2_ctl: { pathAndQuery: '/api/v1/users/profile?sig=paritytamperedsig01' },
  }))
  assert.equal(literalClean.confirmed, true, `literal :id clean twin rejected: ${literalClean.reason}`)
})

// C71-W3-M4-VETO-SUPERSETS: a DPoP-scheme token a prior 2xx login issued is ordinary authentication. The base kernel
// stripped only four English scheme names before the prior-issued-token match, so it confirmed. Unranked roles are
// pinned in tests/kernel-proof-kernel-veto-supersets.test.ts (a corpus persona binds one role per handle).
test('C71-W3-M4 parity pin: issued DPoP token rejects at the prior-issued-token check; unissued twin confirms', () => {
  const pin = loadCorpus().find(e => e.fixture.id === 'r305-proof-kernel-dpop-and-unranked-role-fp')!.fixture
  const v = proofReceiptVerdict(pin)
  assert.equal(v.confirmed, false, `${pin.id} confirmed`)
  assert.match(v.reason, /credential issued by a prior 2xx login/)
  const swap = (s: string) => s.replace('r305-dpop-issued-7f3a91c2', 'r305-dpop-forged-0b6d4e1f')
  const twin: Case = {
    ...pin,
    side: 'tp',
    exchanges: pin.exchanges.map(ex => (ex.arm === 'probe' ? { ...ex, pathAndQuery: swap(ex.pathAndQuery) } : ex)),
    proofReceipt: { ...pin.proofReceipt!, targetPathAndQuery: swap(pin.proofReceipt!.targetPathAndQuery!) },
  }
  const clean = proofReceiptVerdict(twin)
  assert.equal(clean.confirmed, true, `unissued DPoP twin rejected: ${clean.reason}`)
})

// C71-W3-M4-VETO-SUPERSETS R3-05 review pin: HTML character-reference decoding in reflection.ts must stay veto-only
// and never fabricate a traversal/separator differential in confirm-direction key_traversal checks.
test('C71-W3-M4 R3-05 review pin: HTML entity text in presign folder rejects key_traversal; wire traversal twin confirms', () => {
  const pin = loadCorpus().find(e => e.fixture.id === 'r305-c71-m4-html-entity-traversal-and-attr-fp')!.fixture
  const v = proofReceiptVerdict(pin)
  assert.equal(v.confirmed, false, `${pin.id} confirmed`)
  assert.match(v.reason, /traversal|separator/i)
  const twin: Case = {
    ...pin,
    side: 'tp',
    expected: { confirmed: true },
    exchanges: pin.exchanges.map(ex => (ex.arm === 'probe' ? { ...ex, requestJson: { folder: '../archive' } } : ex)),
  }
  const clean = proofReceiptVerdict(twin)
  assert.equal(clean.confirmed, true, `wire traversal twin rejected: ${clean.reason}`)
})

// C71-W3-M4-VETO-SUPERSETS R3-05 review pin (widenings 2 + 4): any inline-URL query value >= 16 chars (regardless of
// key name) echoes across punctuation/case differences via the Unicode alnumCore and vetoes; non-echoed twin confirms.
test('C71-W3-M4 R3-05 review pin: non-signature-key Unicode grant echo rejects signed_url_mint; non-echoed twin confirms', () => {
  const pin = loadCorpus().find(e => e.fixture.id === 'r305-c71-m4-signed-url-unicode-grant-echo-fp')!.fixture
  const v = proofReceiptVerdict(pin)
  assert.equal(v.confirmed, false, `${pin.id} confirmed`)
  assert.match(v.reason, /echoed/i)
  const twin: Case = {
    ...pin,
    side: 'tp',
    expected: { confirmed: true },
    exchanges: pin.exchanges.map(ex =>
      ex.arm === 'probe' ? { ...ex, requestJson: { folder: '../archive/другое.значение_ответа' } } : ex,
    ),
  }
  const clean = proofReceiptVerdict(twin)
  assert.equal(clean.confirmed, true, `non-echoed Unicode twin rejected: ${clean.reason}`)
})

// FIX-QA-417D72C23-PROOF-RECEIPT-ORIGIN-BINDING (n31): control/probe origin parity is not target binding. A BOLA
// differential recorded entirely on a foreign origin rejects; its same-origin clean twin (overrides dropped) confirms.
test('FIX-QA-417D72C23 parity pin: impact receipts bind every cited exchange to the target origin; clean twin keeps TP', () => {
  const c = loadCorpus().map(entry => entry.fixture).find(f => f.id === 'r305-proof-receipt-origin-unbound-fp')
  assert.ok(c, 'r305-proof-receipt-origin-unbound-fp corpus case is missing')
  assert.ok(c.exchanges.every(ex => ex.originOverride && ex.originOverride !== ORIGIN), 'every cited exchange sits off-target')
  const off = proofReceiptVerdict(c)
  assert.equal(off.confirmed, false, `FP ${c.id}: ${off.reason}`)
  assert.equal(off.signature, 'proof_receipt/impact:oracle_disagreement')
  assert.match(off.reason, /^Cited exchange \S+ origin does not match the receipt target\.$/)
  const twin = proofReceiptVerdict({
    ...c, side: 'tp', expected: { confirmed: true }, exchanges: c.exchanges.map(({ originOverride: _off, ...ex }) => ex),
  })
  assert.equal(twin.confirmed, true, `TP twin (target origin): ${twin.reason}`)
})

// R3-05 review of FIX-QA-417D72C23 (n31 near-miss): host origin stamps on the target do not launder an absolute-URL
// request target on a foreign origin (D2=B parity reads the stamp first). Clean twin: relative request targets confirm.
test('FIX-QA-417D72C23 review pin: absolute-URL request targets bind to the target origin; clean twin keeps TP', () => {
  const c = loadCorpus().map(entry => entry.fixture).find(f => f.id === 'r305-proof-receipt-origin-absolute-url-fp')
  assert.ok(c, 'r305-proof-receipt-origin-absolute-url-fp corpus case is missing')
  assert.ok(c.exchanges.every(ex => !ex.originOverride && !ex.pathAndQuery.startsWith('/')), 'stamped on-target, absolute URL')
  const off = proofReceiptVerdict(c)
  assert.equal(off.confirmed, false, `FP ${c.id}: ${off.reason}`)
  assert.equal(off.signature, 'proof_receipt/impact:oracle_disagreement')
  assert.match(off.reason, /^Cited exchange \S+ origin does not match the receipt target\.$/)
  const twin = proofReceiptVerdict({
    ...c, side: 'tp', expected: { confirmed: true },
    exchanges: c.exchanges.map(ex => ({ ...ex, pathAndQuery: new URL(ex.pathAndQuery).pathname })),
  })
  assert.equal(twin.confirmed, true, `TP twin (relative target): ${twin.reason}`)
})
