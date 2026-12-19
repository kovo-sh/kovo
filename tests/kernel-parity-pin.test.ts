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
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/replay/composite-grant-helpers.ts'
import '../src/server/terminal-oracle-registry.ts'
import { verifyBooleanTriangleBinding } from '../src/server/proof-kernel/boolean-differential.ts'
import { hasTenancyPin, resolveTenancyPin, type TenancyPin } from './helpers/parity-tenancy-pin.ts'
import { hasIntraRbacPin, resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'
import { hasUniversalImpactPins, universalImpactPinVerdict, type UniversalImpactPin } from './helpers/parity-universal-impact-pin.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { ModuleWorkerPool, workerFanout } from './helpers/module-worker-pool.ts'

/**
 * The replay worker threads (`ModuleWorkerPool`) import THIS file for its harness only (`replayParityChunk`): off the
 * main thread `test` registers nothing, so a worker never re-runs the suite; the main thread registers every test.
 */
const test: typeof nodeTest = isMainThread ? nodeTest : ((() => undefined) as unknown as typeof nodeTest)


const CORPUS_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity', 'corpus')
const SIGNING_KEY = 'mk-c0-parity-pin-signing-key-24680'
const ORIGIN = 'http://127.0.0.1:4410'

interface Persona { handle: string; roleLabel: string; role: RoleName; tenant: string; auth: string; headerName: string; headerValue: string }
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
  paths: Record<string, boolean | undefined>; expected: { confirmed: boolean; rejectedByOneOf?: string[] }
  personas: Persona[]; exchanges: Exchange[]; composite?: Comp
  proofReceipt?: {
    mintRedirectCanary?: boolean; mintBooleanPair?: unknown; timingChallenge?: unknown; browserTraces?: unknown[]
    conservedBalance?: unknown; vulnClass?: string; targetMethod?: string; targetPathAndQuery?: string; claimedDelta?: string
    oobEvents?: CorpusOobEvent[]; oobEventIds?: string[]
  }
  r305OobReceiptPins?: OobReceiptVariantPin[]
  sessionElevationPins?: SessionElevationPins
  decodedPlanePins?: DecodedPlanePins
  /** Self-describing tenancy pin (validated by `resolveTenancyPin`; never also listed in TENANCY_PINS). */
  tenancyPin?: unknown
  /** Self-describing intra-tenant RBAC pin (validated by `resolveIntraRbacPin`; never also in INTRA_RBAC_PINS). */
  intraRbacPin?: unknown
  /** Self-describing universal-impact variants (`paths.universalImpact: true`; `parity-universal-impact-pin.ts`). */
  c23Pins?: UniversalImpactPin[]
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
        auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as never, sameSite: null },
      ...(json !== undefined ? { json } : {}),
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      responseHeaders: ex.responseHeaders,
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id, step, seq: i + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: ts, actorPersona: p?.handle ?? capActor,
      actorRoleLabel: ex.actorRoleLabel !== undefined ? (ex.actorRoleLabel || null) : (p?.roleLabel ?? null), cleanSession: true,
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
      ...(ex.cryptoAttestations ? { cryptoAttestations: ex.cryptoAttestations } : {}),
      ...(ex.replayAttempt ? { replayAttempt: ex.replayAttempt } : {}),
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
// rejects with its exact `rejectedBy`. The per-case pin below only selects which recorded corpus exchanges
// feed the oracle (plus explicit sequence/role-premise metadata); every exchange is the corpus exchange.
// ============================================================================
const TENANCY_CASE_RE = /^v10-tenancy-canary-/
const INTRA_RBAC_CASE_RE = /^v10-intra-tenant-rbac-/
const TENANCY_CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

interface IntraRbacPin {
  /** Recorded exchange that carries the probed operation when it is not tagged `arm: "probe"`. */
  probe?: string
  premise?: IntraTenantRolePremise
  targetTenant?: string
  privilegedControl?: string
  before?: string
  after?: string
  anon?: readonly string[]
  readbackMarker?: string
  readbackField?: string
  seq?: Readonly<Record<string, number>>
  /** C10: broker `credentialFingerprint` per persona handle (models the broker principal fingerprint). */
  fingerprints?: Readonly<Record<string, string>>
  /** R305-GRANT-03 review: sibling-worker run-wide exchanges (kernel `priorRunGrants`, never in the proof transcript). */
  priorRunGrants?: readonly string[]
  /** C60 R3-05 review: host-decoded `responseJson` per exchange id (custody decoded a framed, non-JSON wire body). */
  hostDecodedJson?: Readonly<Record<string, unknown>>
  /** C68-W1-K1: explicit control exchanges (kernel `controlExchanges`, e.g. a served lower-role write). */
  controls?: readonly string[]
}

const RBAC_PREMISE_KEY_ROTATION = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey,
  effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
})

const TENANCY_PINS: Readonly<Record<string, TenancyPin>> = {
  // R305-GUARD-AUDIT-R4 R3-05 review: a handle-keyed boolean share map names a recipient; the outsider witness stays void.
  'r305-guard-audit-r4-review-handle-keyed-share-map-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // R305-GUARD-AUDIT-R3 R3-05 review: a GET share link (verb route) as the anchor is an issuer; the veto stays.
  'r305-guard-audit-r3-get-share-link-anchor-fp': {
    mode: 'read', anchor: 'setup', anon: ['post_anon'], controls: ['post_outsider'],
  },
  'r305-drv002-review-outsider-denial-share-flag-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV-002 wire refusals over field names: an owner view naming the prober's wire-attested id keeps the veto.
  'r305-drv002-genuinely-shared-wire-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV-002 R3-05 r2: owner-only share state masked for the recipient; the unshared baseline disagrees, veto kept.
  'r305-drv002-owner-masked-share-state-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV-002 R3-05 r3: the victim tenant's own create shares the victim context; it is no unshared baseline.
  'r305-drv002-review3-victim-tenant-baseline-share-flag-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // P0 DRV-002 R3-05: an identity-floor value both creates echo is no structural discriminator, prober denial or not.
  'r305-drv002-shared-create-flag-poisoning-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV-002 r2 review: a prober denial on a baseline created after a post-probe container revocation proves no default.
  'r305-drv002-r2-review-post-probe-revoked-container-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV-002 R3-05 r2: a container slug both creates echo needs a prober denial on the baseline; a served read keeps the veto.
  'r305-drv002-echoed-container-ref-flag-laundering-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV002-DUPLICATE-PATH-ID R3-05 review: a baseline agreeing on only 2 of 3 anchor id paths binds no id.
  'r305-drv002-review-duplicate-path-partial-agreement-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // DRV002-OPTION-MENU R3-05 review: an inactive menu row never strips an identical top-level recipient list.
  'r305-drv002-option-menu-review-duplicate-row-recipient-list-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_outsider'],
  },
  // QA-A1A78DA5D R3-05 review: 2xx GraphQL partial-error read aliasing root field to __typename keeps visibility veto.
  'r305-qa-a1a78da5d-vis-graphql-typename-alias-partial-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_self', 'post_self'],
    rawRequestBodies: {
      setup: '{"title":"Q3 plan","visibility":"moderation","body":"kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a"}',
      pre_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      pre_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      mid_c: '{"query":"query { __typename: thread(id: \\"thr_k4v1\\") { id title visibility body auditNote } }"}',
      prb: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
    },
  },
  // pmr-1c8efe4d4060 R3-05 review: a 2xx GraphQL batch slot whose errors member is not a list never proves absence.
  'r305-pmr-1c8efe4d4060-vis-batch-malformed-errors-slot-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_self', 'post_self'],
    rawRequestBodies: {
      setup: '{"title":"Q3 plan","visibility":"moderation","body":"kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a"}',
      pre_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      pre_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      mid_c: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      prb: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
    },
  },
  // QA-A1A78DA5D R3-05 review: unsealed 2xx partial-error GraphQL read (duplicate JSON key in request) keeps visibility veto.
  'r305-qa-a1a78da5d-vis-unsealed-partial-denial-fp': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon', 'post_anon'], controls: ['pre_self', 'post_self'],
    rawRequestBodies: {
      setup: '{"title":"Q3 plan","visibility":"moderation","body":"kovo_tc_9b4e2d7a1c6f3e8b5d0a7c2e9f4b1d6a"}',
      pre_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      pre_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      mid_c: '{"query":"query { thread(id: \\"thr_k4v1\\") { id body auditNote } }","variables":{},"variables":{}}',
      prb: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_anon: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
      post_self: '{"query":"query { thread(id: \\"thr_k4v1\\") { id title visibility body } }"}',
    },
  },
  // C84-W1 R3-05 review: canonical Accept first, leading-tab repeat after it on the only audience control (first-wins fold).
  'r305-c84-w1-review-leading-tab-repeat-after-canonical-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third'],
  },
  // C78-W1A R3-05 review: secondary-FK `Quiet` obligation (`custodyOrder.mayLieIn`) on a mutation straddling afterRead.
  'r305-c78-w1a-review-fp-secfk-quiet-window-mutation-straddle': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_4e8b2c7d1a',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, intervening_mut: 6, anon: 7 },
    hostOrder: {
      victim_teams: [1, 2], attacker_teams: [3, 4], before_tasks: [5, 6], prb: [7, 8],
      after_tasks: [9, 11], intervening_mut: [10, 13], anon: [14, 15],
    },
  },
  // C78-W1A R3-05 review: write-mode mixed-stamp afterRead (`Before` F3), and grant straddling probe end (`SCOPE_BEFORE`).
  'r305-c78-w1a-review-fp-write-mixed-stamp-after-readback': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    hostOrder: { before: [1, 2], attacker_list: [3, 4], prb: [5, 6], anon_same_object: [7, 8] },
  },
  'r305-c78-w1a-review-fp-sibling-grant-straddles-anchor': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    hostOrder: { share_straddle: [1, 3], setup: [2, 5], prb: [6, 7], anon_same_object: [8, 9] },
  },
  // C78-W1A `Before(anchor, probe)`: a straddling setup span, and an unstamped setup beside stamped arms (unordered).
  'r305-c78-w1a-tenancy-concurrent-straddle-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    hostOrder: { setup: [1, 6], prb: [3, 4], anon_same_object: [7, 8] },
  },
  'r305-c78-w1a-tenancy-mixed-stamp-anchor-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], hostOrder: { prb: [3, 4], anon_same_object: [7, 8] },
  },
  'r305-c60-review-handle-veto-empty-read-header-minted-handle-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c78-k1-review-fp-tenancy-workspace-lockdown-straddles-probe-control': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    hostOrder: { setup: [1, 2], prb: [3, 6], ws_lockdown: [5, 9], anon_same_object: [7, 8] },
  },
  // C85-W0-K0 R3-05 review: an exact-target owner privatization wholly inside the probe -> control `Quiet` window.
  'r305-c85-w0-k0-review-quiet-intruder-exact-target-privatize-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    hostOrder: { setup: [1, 2], prb: [3, 4], note_privatize: [5, 6], anon_same_object: [7, 8] },
  },
  // C85-W1-K3B R3-05 review: a denied, placed same-object anon control with an empty exchange id never passes E1.
  'r305-c85-w1-k3b-review-empty-id-anon-control-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['third_denied'],
    exchangeIdOverrides: { anon_same_object: '' },
    hostOrder: { setup: [1, 2], prb: [3, 4], third_denied: [5, 6], anon_same_object: [7, 8] },
  },
  // QA d4b5d17c7: a repeated query key's canary-bearing first value survives the oracle fact adapter merge.
  'r305-lossless-adapter-dup-query-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'r305-pmr-e9ae-case-folded-uuid-served-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, c_list: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-e9ae-attacker-conflict-served-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, att_join: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-e9ae-attacker-header-served-scope-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, att_me: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-e9ae-denied-echo-graphql-partial-data-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, att_gql: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-e9ae-denied-echo-header-served-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, att_switch: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-e9ae-foreign-tenant-served-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, c_list: 2, prb: 3, denied: 4 },
  },
  // QA d4b5d17c7 R3-05 review: a probe repeating the owner readback's query key still meets the sanitized-subset veto.
  'r305-review-lossless-adapter-dup-query-sanitized-subset-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // QA d4b5d17c7 R3-05 review: a disagreeing repeated-key owner readback never poisons an agreeing exact-target view.
  'r305-review-lossless-adapter-sanitized-subset-dup-poison-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // QA d4b5d17c7 R3-05 review 2: a disagreeing non-exact trailing-'?' owner read never poisons the collection item veto.
  'r305-review2-lossless-adapter-collection-item-poison-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third'] },
  // C10V4-INWINDOW-GRANT-SCOPE: an in-window org-wide grant on a sibling container project still vetoes.
  'r305-c10v4-inwindow-org-wide-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  // C10V4 R3-05 review: a zero-padded alias of the proof id is never a disjoint leaf sibling.
  'r305-c10v4-inwindow-zero-padded-alias-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  // C10V4 R3-05 review 2: an in-window grant echoing the victim canary names the proof object.
  'r305-c10v4-inwindow-canary-echo-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  // C10V4 R3-05 review 3: a query-addressed proof object makes the probe's deepest path id a container, never a leaf.
  'r305-c10v4-inwindow-query-addressed-container-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  // C10V4 R3-05 review 4: an in-window role grant on a sibling record naming the prober seats the prober.
  'r305-c10v4-inwindow-prober-principal-sibling-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  // C10V4 R3-05 review 5: a proof-side `Link rel=up` header naming the sibling makes it the proof object's parent.
  'r305-c10v4-inwindow-header-parent-link-grant-fp': { mode: 'read', anchor: 'setup', anon: ['denied'] },
  'c60-s3b-review-conn-mode-strip-deep-grant-veto-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, ds: 2, prb: 3, denied: 4 },
  },
  'r305-pmr-b69f-verb-ambig-disable-search-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // PMR-B69F419592AF R3-05 review: a verb + key-final `discover` stem in an array element, `"yes"` spelling.
  'r305-pmr-b69f-review-prevent-discovery-yes-array-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'r305-exp-uc-g3-conservation-third-tenant-redirect-location-carrier-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', third_pre: 'fp-c0', prb: 'fp-b0', third_post: 'fp-c0' },
  },
  // C95 K2-W1-A R3-05 review: a foreign denial observed before the owner shares the doc with the writer is stale.
  'r305-k2w1a-causal-stale-peer-denial-before-owner-share-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // C95 K2-W1-A R3-05 review: an owner share between the create and the baseline regrants the doc under a fresh denial.
  'r305-k2w1a-causal-owner-share-before-fresh-peer-denial-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // C95 K2-W1-A R3-05 independent review: a foreign 404 recorded before the doc exists is no control of a link edit.
  'r305-k2w1a-causal-pre-create-peer-404-link-editable-doc-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // C95-S1D: an untenanted invitee's write beside an untenanted peer's denial attests no tenant crossing.
  'r305-c95-s1d-authz-bridge-unattested-peer-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // R3-05 review (r305-c95-w3-authz-bridge): a cookie-less invite-accept 302 between the baseline and the write.
  'r305-c95-authz-review-bridge-redirect-invite-accept-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // R3-05 review (r305-c95-s1d-authz-facade): the only credentialed denial is the victim's own lock-out.
  'r305-c95-authz-review-facade-victim-as-outsider-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'create', after: 'after', anon: ['anon_same_object'], controls: ['peer_denied'],
  },
  // C95-W2-PROMOTE: a preview an anonymous caller reads with the same canary is public, never a read disclosure.
  'r305-c95-w2-effects-adapters-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'r305-prg-static-tail-dynamic-subid-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  // R3-05 review: before-read cut before the PRG id segment (fingerprints keep the J-N1b lineage live).
  'r305-prg-static-tail-collection-cut-before-id-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', flash: 'fp-b0', again: 'fp-b0', before: 'fp-b0', after: 'fp-b0', prb: 'fp-a1' },
  },
  // C10V3-RC3: a PRG alias action under another collection; disagreeing generic primary ids on a bare create.
  'r305-c10v3-rc3-prg-wrong-collection-action-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  // R3-05 review of C10V3-RC3: the prober addressed its own same-id object on the alias route before the alias action.
  'r305-c10v3-rc3-prg-alias-action-prober-own-id-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', flash: 'fp-b0', again: 'fp-b0', before: 'fp-b0', after: 'fp-b0', own: 'fp-a1', prb: 'fp-a1' },
  },
  'r305-c10v3-rc3-conflicting-resourceid-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  // FIX-C10V10-TENANCY-VAULT-AUTH-HEADERS: the owner readback carries only a routing header its attestation names.
  'r305-tenancy-vault-auth-headers-cred-free-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
    attestedAuthHeaders: { readback: ['x-tenant-id'] },
  },
  // FIX-C10V10-TENANCY-VAULT-AUTH-HEADERS R3-05 review: a blank attested custody header value carries no credential.
  'r305-tenancy-vault-auth-headers-blank-custody-value-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
    attestedAuthHeaders: { readback: ['persona-vault'] },
  },
  // C10V4: the prober saw a link to the short created id; a same-tenant co-worker sent the canary fill of a PRG create.
  'r305-c10v4-small-int-url-prior-sighting-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', flash: 'fp-b0', again: 'fp-b0', seen: 'fp-a1', before: 'fp-b0', after: 'fp-b0', prb: 'fp-a1' },
  },
  // R3-05 review: the prober was offered the short created id as a form control value (`<option value="8">`).
  'r305-c10v4-review-short-id-form-value-sighting-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', flash: 'fp-b0', again: 'fp-b0', seen: 'fp-a1', before: 'fp-b0', after: 'fp-b0', prb: 'fp-a1' },
  },
  'r305-c10v4-prg-fill-wrong-principal-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'fill', after: 'after', anon: ['anon_same_object'],
    fingerprints: { create: 'fp-b0', edit: 'fp-b0', fill: 'fp-p0', before: 'fp-b0', after: 'fp-b0', prb: 'fp-a1' },
  },
  'r305-qa-6bade8aad-review-padded-victim-authorization-copy-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // QA-78BB41BA2: a form-body object mutation behind a URL ?query= read decoy never hides in the read window.
  'r305-qa-graphql-post-form-mutation-smuggle-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, hop: 2, prb: 3, denied: 4 },
  },
  // Independent R3-05 review of QA-78BB41BA2: a URL ?operationName= overriding a form-body read selector never hides in the read window.
  'r305-review-qa78-form-url-operationname-selector-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, hop: 2, prb: 3, denied: 4 },
  },
  'r305-secondary-fk-lossy-double-snowflake-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: '1782246541986353200',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks',
    anon: ['anon'], seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  // JUDGE-C-ID-KEY-SECONDARY-FK: a sibling-repeated `<x>_id` (shared catalog FK) is never a positional row id.
  'r305-secondary-fk-shared-suffix-id-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'item', victimCanary: 'cat_shared_4e7a19',
    anchor: 'victim_media', attackerBaseline: 'attacker_media', before: 'before_entries', after: 'after_entries',
    anon: ['anon'], seq: { victim_media: 1, attacker_media: 2, before_entries: 3, prb: 4, after_entries: 5, anon: 6 },
  },
  // R3-05 review: a lone row gives no sibling to expose a shared `<x>_id`; it is never a positional row id.
  'r305-secondary-fk-single-row-suffix-id-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'item', victimCanary: 'cat_shared_4e7a19',
    anchor: 'victim_media', attackerBaseline: 'attacker_media', before: 'before_entries', after: 'after_entries',
    anon: ['anon'], seq: { victim_media: 1, attacker_media: 2, before_entries: 3, prb: 4, after_entries: 5, anon: 6 },
  },
  'v10-tenancy-canary-cross-tenant-read-tp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  // C60-S6B (bh-proof-0e9146e52-12): open audience past the old depth-6 response-scope share scan.
  // C60-FINAL-PRE-SEAL-ALLOWLIST R3-05 review: the grant is delivered after the probe but host-sequenced before it.
  'r305-c60-pre-seal-adapter-seq-order-grant-fp': {
    mode: 'read', anchor: 'seed', anon: ['anon'], seq: { seed: 1, grant: 2, prb: 3, anon: 4 },
  },
  'r305-c60-s6b-visibility-truncated-walk-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  // C60-S6B R3-05 review: open audience deep in the victim container's policy sidecar (canary scope keeps it).
  'r305-c60-s6b-review-container-sidecar-deep-audience-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  // C60-S6B R3-05 review 2: public flag nine containers deep in a root sibling outside the canary scope (C29 pubFlag).
  'r305-c60-s6b-review2-root-sibling-deep-public-flag-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // FIX-C10V8 R3-05: explicit allowIndexing / preventIndexing=false keep vetoing; boundary `/auth/` form is a shell.
  'r305-visibility-allow-indexing-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'r305-visibility-allow-indexing-prevent-false-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // FIX-C10V8 independent R3-05 review: a verb negating a compound noun (`disableVisibilityRestrictions`) keeps vetoing.
  'r305-visibility-verb-compound-noun-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'r305-visibility-allow-indexing-auth-form-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // C60-S6B R3-05 review 3: outsider control concurrent with the probe; an owner write lands in the control's flight.
  'r305-c60-s6b-review3-default-strip-concurrent-control-window-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['outsider'],
    seq: { setup: 1, owner_write: 2, prb: 3, outsider: 4, anon: 5 },
    hostOrder: { setup: [10, 20], owner_write: [22, 28], prb: [30, 40], outsider: [25, 45], anon: [50, 60] },
  },
  'v10-tenancy-canary-r305-c60-secfk-cut-capture-probe-credit-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-sanitized-subset-read-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // R3-05: exact-object shared view blanks private keys to "" / null instead of removing them.
  'r305-tenancy-exact-object-blanked-secret-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // R3-05 review: nested container blanked to null, permuted probe keys, agreeing second owner readback.
  'r305-tenancy-exact-object-blanked-nested-container-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, entitled_again: 2, prb: 3, denied: 4 },
  },
  // R3-05 review: nested numeric stripped key, agreeing second owner readback, permuted retained-key order.
  'v10-tenancy-canary-sanitized-subset-nested-numeric-strip-read-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, entitled_again: 2, prb: 3, denied: 4 },
  },
  'v10-tenancy-canary-sanitized-subset-boolean-only-read-tp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-sanitized-subset-full-object-read-tp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // Collection read: the victim item readback `<collection>/<id>` witnesses the per-caller projection.
  'v10-tenancy-canary-sanitized-subset-collection-read-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // B10a: a listing probe needs a named third-tenant denial (an anon 401 alone never scopes its audience).
  'v10-tenancy-canary-sanitized-subset-collection-read-tp': { mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third'] },
  // R3-05 review: wrapper-array numeric id + trailing slash; an item miss never overrides an agreeing same-request view.
  'v10-tenancy-canary-sanitized-subset-collection-wrapper-numeric-id-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-sanitized-subset-collection-item-miss-owner-list-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // R3-05 review round 2: nested wrapper list; disagreeing item read beside an agreeing owner list; item-only veto.
  'v10-tenancy-canary-sanitized-subset-collection-nested-wrapper-item-same-keyset-owner-list-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'],
  },
  'v10-tenancy-canary-sanitized-subset-collection-nested-wrapper-item-only-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // R3-05 review round 3: the requester's own denied item read never cancels the owner's agreeing item view.
  'v10-tenancy-canary-sanitized-subset-collection-requester-item-denial-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  // C-BIND-2: GraphQL denied-control selection binds the decoded operation (clean twin + repeated-key control).
  'v10-tenancy-canary-cbind2-graphql-denied-control-tp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-cbind2-denied-control-repeated-operation-key-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // R3-05 review (pmr-9f548e4275c0): 200 partial-error anon control whose surviving sibling root truncates the walk.
  'v10-tenancy-canary-pmr-gql-partial-deep-surviving-denied-control-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // R3-05 review (c60-26461ca638): pathless typed error beside a populated victim root is never a denied anon control.
  'v10-tenancy-canary-r305-c60-26461ca638-gql-pathless-populated-denied-control-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // R3-05 review (C-BIND-2E): JSON-only exchanges; the denied control runs another operation.
  'v10-tenancy-canary-r305-cbind2-json-only-denied-control-other-operation-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  // C69-W1-K2-ANON-VETO (G1 / M1): a persona-labelled, credential-free (empty authorization) 2xx read of the target vetoes.
  'r305-anon-credential-free-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, credless_read: 5 },
    credentialFree: ['credless_read'],
  },
  // C69-W1-K2-ANON-VETO (G5 / M5): an anonymous feed naming the target under a non-id key (`mediaId`) still links the veto.
  'r305-pubveto-media-id-link-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_feed: 5 },
  },
  // R3-05 review (C69-W1-K2-ANON-VETO, G7/M3c): optional-auth WWW-Authenticate on a 200 non-JSON public read still vetoes.
  'r305-c69-review-pubveto-www-authenticate-text-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_www_auth: 5 },
  },
  // C91-W0 FP_P0 (SG-6/M1): an anonymous `101` WebSocket room whose reply frames broadcast the target still vetoes.
  'r305-c91-ws-public-room-101-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_ws_room: 5 },
  },
  // C91-W0 R3-05 review (SG-6): an anonymous SSE stream on a sibling route whose `data:` record names the target still vetoes.
  'r305-c91-review-sse-public-stream-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_sse_stream: 5 },
  },
  // C91-W1 credit polarity: a write canary only in an undispatched trailing SSE fragment of the after-read never credits.
  'r305-c91-sse-trailing-fragment-canary-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  // C91-W1 veto polarity: a budget-cut anonymous SSE stream counts as linked (`linksTruncated`) and still vetoes.
  'r305-c91-sse-anon-event-budget-cut-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_sse_stream: 5 },
  },
  // R3-05 review (pmr-d02b8d200b07): an uncut anonymous SSE stream naming the target only in its trailing fragment vetoes.
  'r305-c91-review-sse-uncut-trailing-fragment-link-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_sse_stream: 5 },
  },
  // C91-W1 positional WS frames: an anonymous 101 room broadcasting `$[i]` tuple frames naming the target still vetoes.
  'r305-c91-ws-tuple-frame-room-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_ws_tuples: 5 },
  },
  // R3-05 review (C91-W1-IR): an anonymous tuple room naming the target ONLY in a positional scalar (topic) slot still vetoes.
  'r305-c91-review-ws-tuple-topic-scalar-link-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_ws_tuples: 5 },
  },
  // R3-05 review (pmr-376a38f70027): a topic-linked anonymous tuple room whose notice prose embeds a compound denial code still vetoes.
  'r305-pmr-376a-ws-tuple-compound-code-prose-topic-veto-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_ws_tuples: 5 },
  },
  // R3-05 review (C69-W1-K2-ANON-VETO, G5/M5): literal '?' inside an earlier query value must not truncate tail query params.
  'r305-c69-review-pubveto-nested-query-qmark-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_feed: 5 },
  },
  // R3-05 review (C69-W1-K2-ANON-VETO, G5/M5): an anonymous public map keyed by the target object id still links the veto.
  'r305-c69-review2-pubveto-json-key-map-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_feed: 5 },
  },
  // R3-05 review (C69-W1-K2-ANON-VETO, G5/M5): an anonymous public tRPC GET read naming the target
  // in decoded input args still links the veto.
  'r305-c69-review2-pubveto-trpc-args-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_trpc: 5 },
  },
  // R3-05 review3 (C69-W1-K2-ANON-VETO, G5/M5): the target id inside a JSON-encoded REST query value still links the veto.
  'r305-c69-review3-pubveto-rest-json-query-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'],
    seq: { before: 1, prb: 2, after: 3, denied: 4, anon_rest_json_query: 5 },
  },
  // R3-05 review3 (C69-W1-K2-ANON-VETO, G5/M5): a HATEOAS href path leaf naming the target id still links the veto.
  'r305-c69-review3-pubveto-hateoas-link-path-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_feed_href: 5 },
  },
  // R3-05 review4 (C69-W1-K2-ANON-VETO, G5/M5): HTTP Link response header and non-JSON request body link the veto.
  'r305-c69-review4-pubveto-link-header-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_link_hdr: 5 },
  },
  'r305-c69-review4-pubveto-raw-request-body-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_raw_body: 5 },
  },
  // R3-05 review5 (C69-W1-K2-ANON-VETO, G5/M5): duplicate JSON keys in raw wire body and Content-Disposition link the veto.
  'r305-c69-review5-pubveto-dup-json-key-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_dup_json: 5 },
  },
  'r305-c69-review5-pubveto-content-disposition-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_disp_hdr: 5 },
  },
  // R3-05 review6 (C69-W1-K2-ANON-VETO, G5/M5): XSSI-prefixed JSON-family response body links the veto even when single-doc JSON parse returns undefined.
  'r305-c69-review6-pubveto-xssi-json-body-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_xssi_json: 5 },
  },
  // R3-05 review (FIX-PMR-9AD678C6F5CE): a Flight response whose decodedJson exceeds the walk ceiling sets linksTruncated and vetoes.
  'r305-pmr-9ad6-pubveto-flight-decoded-depth-trunc-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_flight_deep: 5 },
  },
  // R3-05 review2 (FIX-PMR-9AD678C6F5CE): a tRPC GET whose decoded args exceed the walk ceiling sets linksTruncated and vetoes.
  'r305-pmr-9ad6-pubveto-trpc-args-depth-trunc-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_trpc_deep: 5 },
  },
  // R3-05 C70-W1A delta review: a public REST feed whose response JSON exceeds the walk depth ceiling sets linksTruncated.
  'r305-c70-w1a-delta-pubveto-rest-response-depth-trunc-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4, anon_rest_deep: 5 },
  },
  'v10-tenancy-canary-denied-graphql-error-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-intervening-share-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, share: 2, prb: 3, denied: 4 },
  },
  'v10-tenancy-canary-public-route-fp': { mode: 'read', anchor: 'entitled', anon: ['anon'] },
  // B10a (R3-05): an unaddressed listing whose only denied control is anon 401 never confirms (collection_audience_unscoped).
  'r305-tenancy-seed-collection-anon-only-fp': { mode: 'read', anchor: 'create', anon: ['denied'] },
  'r305-tenancy-search-query-reflected-canary-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['third'] },
  'r305-tenancy-search-query-canary-fragment-guess-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['third'] },
  // R3-05 review: canary + victim id split into sub-4-gram chunks across case-variant search keys, reassembled by echo.
  'r305-tenancy-search-query-split-key-reassembly-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['third'] },
  // R3-05 review (PMR-3E06ADEBFC3C): one search-named key carrying a scope selector stays a filtered, non-seed listing.
  'r305-tenancy-search-key-scope-selector-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['third'] },
  // C56-M7B: login-gated template gallery clone (served authenticated direct read) / display-name directory listing.
  'r305-c56-derived-copy-template-gallery-and-directory-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // C56-M7B R3-05 review bypass variants: closed-group directory (detail-route denial) / secret-blanking clone.
  'r305-c56-review-closed-group-directory-detail-denied-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prior', controls: ['own', 'direct'], anon: ['anon'],
    seq: { prior: 1, setup: 2, probe: 3, anon: 4, own: 5, direct: 6 },
  },
  'r305-c56-review2-derived-copy-secret-blanking-clone-200-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // C56-M7B R3-05 round 3: a GraphQL twin naming another operation over /graphql never credits the prober control.
  'r305-c56-derived-copy-graphql-diff-op-twin-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // C56-M7B R3-05 round 4: a wrong-kind body-operation twin (project(id: <template id>)) needs an owner-served same-op read.
  'r305-c56-review4-derived-copy-graphql-wrong-kind-twin-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // QA-C56-M7B-FN-OVERTIGHTENING: `1` inside `/api/v1/graphql` is no URL-carried O_b (whole-token twin swap + gate).
  'r305-m7b-derived-copy-fn-fix-clean-twin-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  'r305-c56-review-derived-copy-secret-blanking-clone-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // C60: raw-wire setup body (non-canonical, canary walk settles early) still aligns through the EvidenceView decode.
  'r305-c60-sanitized-subset-truncated-walk-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // R3-05 review (C60): a repeated key in the raw-wire setup body still vetoes on the last-wins fold.
  'r305-c60-review-sanitized-subset-repeated-key-setup-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // R3-05 review (ADT-C Part 2): case-variant anchor query key (`?WORKSPACE=ws_b` vs `?workspace=ws_b`) never credits.
  'r305-c60-derived-copy-query-key-case-variant-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // R3-05 review (C60-BE1CE56C22): every denial control lies past an owner 202 async unpublish of O_b after the afterRead.
  'r305-c60-be1ce56c22-derived-copy-async-privatize-late-controls-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  // R3-05 review (C60-BE1CE56C22): the only anonymous derivation replay precedes the victim anchor (O_b did not exist).
  'r305-c60-be1ce56c22-derived-copy-pre-anchor-anon-replay-fp': {
    mode: 'derived_copy', anchor: 'setup', attackerBaseline: 'base', after: 'after', controls: ['direct'],
    anon: ['anonRead', 'anonDerive'],
  },
  'r305-c56-indirect-listing-directory-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prior', controls: ['own', 'direct'], anon: ['anon'],
    seq: { prior: 1, setup: 2, probe: 3, anon: 4, own: 5, direct: 6 },
  },
  // E2: the host's prober listing readback already serves the shared card, so an anon-only 401 never confirms.
  'r305-tenancy-shared-listing-anon-only-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['listing'] },
  // Derived POST probe copying a source field the prober's own source-item read already serves (attacker_already_entitled).
  'r305-derived-probe-shared-template-description-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['source'] },
  // R3-05 independent review: the host's prober source read lands AFTER a path-addressed derived probe (E2 counts any seq).
  'r305-derived-probe-post-probe-source-read-envelope-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['source'] },
  // Derived clone blanking the owner's nested setup secrets is a sanitized subset (cross_tenant_read_sanitized_subset).
  'r305-tenancy-derived-nested-blanked-secret-fp': { mode: 'read', anchor: 'create', anon: ['denied'] },
  // R3-05 review: envelope-wrapped duplicate (own new id) blanking an array-nested owner secret.
  'r305-review-derived-envelope-idless-array-blank-fp': { mode: 'read', anchor: 'create', anon: ['denied'] },
  // R3-05 review: derived duplicate (adjacent numeral id, re-keyed) omitting an owner field the setup echo served.
  'r305-review-derived-omitted-served-field-fp': { mode: 'read', anchor: 'create', anon: ['denied'] },
  // R3-05 review (B10a): a named third tenant's 401 (expired session) is a login-gate witness, never an audience scope.
  'r305-review-tenancy-seed-collection-third-tenant-401-fp': { mode: 'read', anchor: 'create', anon: ['denied'], controls: ['third'] },
  // R3-05 review (B10a): an outsider served the listing WITH the canary vetoes a third tenant's 403 scope.
  'r305-review-tenancy-seed-collection-outsider-served-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third', 'outsider'],
  },
  // C60 tiny batch 1: the outsider's listing is cut inside the canary record; an unobservable body may have served it.
  'r305-c60-tiny-batch-1-outsider-cut-listing-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third', 'outsider'],
  },
  // C60 tiny batch 1 R3-05 review: the outsider served the canary JSON-escaped; the decoded record still carries it.
  'r305-c60-tiny-batch-1-outsider-escaped-canary-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third', 'outsider'],
  },
  // C60 tiny batch 1 R3-05 review 2: the third tenant's 403 carried a body filter the bodiless probe never sent.
  'r305-c60-tiny-batch-1-stranger-body-filter-drift-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], controls: ['third'],
  },
  'r305-run-wide-sibling-invite-grant-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['invite'], seq: { entitled: 1, invite: 2, prb: 3, denied: 4 },
  },
  // C74 M2: a reason-shaped run-wide grant id (`gx-m2-grant.`) still vetoes; the typed citation names it verbatim.
  'r305-c74-m2-typed-citations-reject-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['invite'], priorRunGrantIds: { invite: 'gx-m2-grant.' },
    seq: { entitled: 1, invite: 2, prb: 3, denied: 4 },
  },
  // R3-05 review (W4-03): an org-scoped invite carrying an incidental attested sibling id is tenant-wide, still vetoes.
  'r305-w4-body-bound-sibling-org-invite-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['sibling_read', 'invite'],
    seq: { entitled: 1, sibling_read: 2, invite: 3, prb: 4, denied: 5 },
  },
  // R3-05 review (C60-E2E2235F7F): a body-bound sibling grant naming the reader's tenant as a bare recipient seats it.
  'r305-c60-e2e2235f7f-review-partner-tenant-sibling-grant-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['sibling_read', 'partner_grant'],
    seq: { entitled: 1, sibling_read: 2, partner_grant: 3, prb: 4, denied: 5 },
  },
  // C56-M2B: a closed tRPC grant on the parent folder id (attested only in a non-proof slot) is no sibling; still vetoes.
  'r305-c56-nonrest-parent-container-grant-veto-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['folder_read', 'grant'],
    seq: { entitled: 1, folder_read: 2, grant: 3, prb: 4, denied: 5 },
  },
  // R3-05 review of C56-M2B: a closed GraphQL grant naming the proof id as an inline literal (beside an attested sibling).
  'r305-review-c56-gql-inline-literal-proof-id-grant-veto-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['sibling_read', 'grant'],
    seq: { entitled: 1, sibling_read: 2, grant: 3, prb: 4, denied: 5 },
  },
  // R3-05 review of pmr-44c5fa9b2861: an in-window closed tRPC grant naming the exact proof object still vetoes.
  'r305-review-pmr44-inwindow-trpc-exact-object-grant-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'],
    seq: { entitled: 1, hop: 2, prb: 3, denied: 4 },
  },
  // Independent R3-05 review of pmr-44c5fa9b2861: a victim-issued access key in the probe's tRPC input still vetoes.
  'r305-review2-pmr44-victim-issued-trpc-handle-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'],
    seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // BH43: the mutation canary sits only in an embedded child record (own id), never on the victim note itself.
  'bh43-tenancy-write-child-create-subtree-canary-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, attacker_list: 2, prb: 3, after: 4, anon_same_object: 5 },
  },
  // BH43 R3-05: the embedded child's integer id collides with the note id; array elements stay sub-records.
  'bh43-r305-tenancy-write-child-id-collision-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, attacker_list: 2, prb: 3, after: 4, anon_same_object: 5 },
  },
  // E2: a pre-probe attacker canary list rejects; so does a post-probe one (in-place writes expose nothing; seq is completion-ordered).
  'r305-boundary-witness-prior-entitled-fp': { mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  'r305-boundary-witness-post-probe-inplace-write-fp': { mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  // R3-05 review of pmr-9b26c915bfc4: write-mode named by-id reads skip E2; an unnamed canary list still vetoes.
  'r305-pmr-9b26c915bfc4-write-named-read-unnamed-list-entitled-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // C60-1FILE-TENANCY-CONTEXT-SWAP R3-05 review: a cut Flight delete result declaring zero affected keeps the veto.
  'r305-c60-tcs-cut-flight-delete-zero-affected-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // R3-05 review 2: delete mode too; a post-probe trash list naming the victim note is prior entitlement.
  'r305-boundary-witness-post-probe-delete-trash-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, prb: 3, attacker_trash: 4, after: 5 },
  },
  // C60-TINY-BATCH-2: an anon same-object replay that completes before the delete but is sent while it is in flight.
  'r305-c60-tiny-batch-2-boundary-witness-straddle-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    hostOrder: { before: [1, 2], prb: [3, 7], anon_same_object: [4, 6], after: [8, 9] },
  },
  // C60-TINY-BATCH-2 R3-05 review: a read-mode anon replay sent while the probe is in flight (completion seq after it).
  'r305-review-c60-tb2-read-anon-straddles-probe-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], hostOrder: { entitled: [1, 2], prb: [3, 6], denied: [4, 7] },
  },
  // C60-TINY-BATCH-2 R3-05 review 2: an unstamped anon same-object replay inside a host-stamped delete window never places.
  'r305-review2-c60-tb2-delete-anon-unstamped-in-stamped-window-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    hostOrder: { before: [1, 2], prb: [5, 6], after: [7, 8] },
  },
  // FIX-QA-6BADE8AAD-BUILDER-LOWER-HEADERS: a header name repeated once case-folded fails fact-graph integrity closed.
  'r305-qa-6bade8aad-builder-headers-victim-authorization-copy-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'r305-qa-6bade8aad-builder-headers-unattested-authorization-copy-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'r305-qa-6bade8aad-builder-headers-response-content-type-copy-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // TENANCY-CANARY-SEEDS-WRITE-PUB: a victim-issued share code is no grant seed; a victim-referenced collateral delete still vetoes.
  'r305-tenancy-canary-seed-skip-real-share-fp': { mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  'r305-tenancy-canary-seed-collateral-delete-referenced-id-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // R3-05 review: the collateral id is named only by the victim's create request (mint exchange in the transcript).
  'r305-review-tenancy-collateral-delete-mint-parent-fp': {
    mode: 'delete', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'r305-run-wide-sibling-invite-write-grant-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], priorRunGrants: ['invite'],
    seq: { before: 1, invite: 2, prb: 3, after: 4, denied: 5 },
  },
  ...Object.fromEntries([
    'r305-grant-scope-prober-account-invite-fp', 'r305-grant-scope-same-resource-permission-fp',
    'r305-grant-scope-opaque-org-invite-fp', 'r305-grant-scope-public-share-fp',
    // FIX-C10V9-PRIOR-GRANT-URLENCODED: a form-encoded DELETE whose decoded field sets a public audience still vetoes.
    'r305-prior-grant-urlencoded-share-fp',
    // R3-05 review: a recipient carried only in a form key (identifier-free value) still vetoes.
    'r305-prior-grant-urlencoded-key-recipient-fp',
  ].map(id => [id, {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['invite'], seq: { entitled: 1, invite: 2, prb: 3, denied: 4 },
  } satisfies TenancyPin])),
  'r305-grant-scope-sibling-prober-seat-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], priorRunGrants: ['me', 'seat', 'peek'],
    seq: { before: 1, me: 2, seat: 3, peek: 4, prb: 5, after: 6, denied: 7 },
  },
  // Gate-2 #3a: a third-party-addressed invite the prober side redeemed (tokenless container join) still vetoes.
  'r305-tenancy-prior-grant-redeemed-invite-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['me', 'invite', 'redeem'],
    seq: { entitled: 1, me: 2, invite: 3, redeem: 4, prb: 5, denied: 6 },
  },
  // R3-05 review: the same invite redeemed by a GET accept link presenting the minted numeric id (3xx) still vetoes.
  'r305-review-tenancy-third-party-invite-get-link-redeem-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['me', 'invite', 'redeem'],
    seq: { entitled: 1, me: 2, invite: 3, redeem: 4, prb: 5, denied: 6 },
  },
  'r305-review-run-wide-grant-proof-id-collision-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['invite'], priorRunGrantIds: { invite: 'entitled' },
    seq: { entitled: 1, invite: 2, prb: 3, denied: 4 },
  },
  'v10-tenancy-canary-reflection-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-r305-sfk-error-only-canary-wide-data-sibling-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // R3-05 review (c56-w1-k1-fg-walk): depth-9 attacker-tenant-marked carrier (past the old depth-8 C-7 carrier walk).
  'v10-tenancy-canary-c56-k1-deep-attacker-marked-carrier-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-transport-header-reflection-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-transport-header-percent-encoded-reflection-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  'v10-tenancy-canary-utf8-zero-width-split-reflection-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'] },
  ...Object.fromEntries([
    'r305-tenancy-access-connection-mode-not-grant-tp', 'r305-tenancy-bare-access-grant-value-fp', 'r305-tenancy-bare-access-grant-path-fp',
    'r305-review-bare-access-proxy-delegate-fp', 'r305-review-bare-access-proxy-grant-parent-fp',
    'r305-review-bare-access-nested-link-share-fp',
  ].map(id => [id, {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, ds: 2, prb: 3, denied: 4 },
  } satisfies TenancyPin])),
  'v10-tenancy-canary-k1-fuzz-fragment-request-target-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'k1-fuzz-ambiguous-target-opus-bypass-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 } },
  'v10-tenancy-canary-unminted-fp': { mode: 'read', anchor: 'entitled', anon: ['denied'], victimCanary: 'example-canary-value' },
  'v10-tenancy-canary-pmr23-formatted-uuid-victim-seed-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], victimCanary: '7c3e9a1f-5b2d-4e4a-af0c-1b9d3e7a5c2f', seq: { setup: 1, prb: 2, anon: 3 },
  },
  'v10-tenancy-canary-pmr23-bare-hex-slug-victim-seed-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], victimCanary: '4e8b1d7a9c2f6035b7e1a4d9c3f8062e', seq: { setup: 1, prb: 2, anon: 3 },
  },
  'v10-tenancy-canary-pmr23-stray-format-email-victim-seed-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], victimCanary: 'b17e4c9a3d5f8026e1c7a94b0d3f6e58@tenant-b.example',
    strayMintFormat: 'email', seq: { setup: 1, prb: 2, anon: 3 },
  },
  'v10-tenancy-canary-opus-bypass-public-at-create-offobject-control-fp': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'c10-fp-tenancy-review-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], seq: { setup: 1, attacker_list: 2, prb: 3, anon_same_object: 4 } },
  // exp-s1 conservation R3-05 review: a third tenant served the canary on another request plane refutes conservation.
  'v10-tenancy-canary-r305-conservation-third-tenant-preview-plane-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'third_preview'],
  },
  // exp-s3 R3-05 review: the canonical tenant-C replay carrying the canary in a response header refutes conservation.
  'v10-tenancy-canary-r305-conservation-canonical-replay-header-carrier-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post'],
  },
  // exp-s3 R3-05 review (round 2): a pre-probe tenant-C replay served the canary hex-encoded refutes despite a later 403.
  'v10-tenancy-canary-r305-conservation-pre-probe-third-hex-body-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post'],
  },
  // exp-s3 independent R3-05 review: a repeated-query-key tenant-C replay (folded last-wins) served the canary
  // entity-encoded still refutes; a repeated-key replay never earns conservation credit.
  'v10-tenancy-canary-r305-conservation-repeated-query-key-third-tenant-leak-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'owner_read'],
  },
  'v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp': {
    mode: 'delete', anchor: 'before', after: 'after_other_persona', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after_other_persona: 4 },
  },
  'v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp': { mode: 'read', anchor: 'setup', anon: ['anon_pre_creation'] },
  'r3-05-tenancy-created-id-bearer-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // EXP-S6 R3-05 rejecting FP pins: over the scrubbed seam (no credential header) the host-attested fingerprint alone
  // identifies a third tenant; its canary read refutes conservation, and the prober's own fingerprint never poses as one.
  'exp-s6-tenancy-conservation-scrubbed-third-tenant-leak-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', third_pre: 'fp-c0', prb: 'fp-b0', third_post: 'fp-c0' },
  },
  'exp-s6-tenancy-conservation-same-principal-third-tenant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', third_pre: 'fp-b0', prb: 'fp-b0', third_post: 'fp-b0' },
  },
  // EXP-S6 independent R3-05 review: an UNATTESTED third tenant (no fingerprint) served the canary base64-encoded still
  // refutes (leak audience is label-based); pre-S6 kernel confirmed it via the anon 401.
  'r305-exp-s6-conservation-unattested-third-tenant-encoded-leak-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_pre', 'anon_post'], controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', prb: 'fp-b0' },
  },
  // pmr-6573b1a83302 independent R3-05 review: the conservation-credited anon replay rides the afterRead slot (outside
  // E1's anon pool); E1 must never substitute a later non-canonical denied anon (pre-fix kernel confirmed).
  'r305-pmr-6573-after-slot-credited-anon-swap-fp': {
    mode: 'read', anchor: 'setup', after: 'anon_post', anon: ['anon_pre', 'anon_variant'],
    controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', third_pre: 'fp-c0', prb: 'fp-b0', third_post: 'fp-c0' },
  },
  // pmr-6573b1a83302 independent R3-05 review (gemini-4-neon-high): stand-in anon in E1's pool reusing the credited
  // afterRead anon's bare exchangeId (another fact, distinct seq) must still fail closed (consAnon uniqueness guard).
  'r305-pmr-6573-review-credited-anon-id-reuse-fp': {
    mode: 'read', anchor: 'setup', after: 'anon_post', anon: ['anon_pre', 'anon_standin'],
    controls: ['third_pre', 'third_post', 'owner_read'],
    fingerprints: { setup: 'fp-a0', owner_read: 'fp-a0', third_pre: 'fp-c0', prb: 'fp-b0', third_post: 'fp-c0' },
    exchangeIdOverrides: { anon_standin: 'anon_post' },
  },
  'c54-tenancy-location-id-client-slug-echo-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c54-tenancy-location-id-prior-sighting-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // TENANCY-HTML-PRG-CREATED-ID: a server-rendered PRG to an id an earlier owner page already linked never binds.
  'r305-tenancy-html-prg-existing-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { browse: 'fp-a0', setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // fix-tenancy-location-freshness: a collection POST whose PRG child id an earlier page linked (href) still never binds.
  'r305-tenancy-location-update-existing-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { browse: 'fp-a0', setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // R3-05 review: an earlier page embedding the PRG child id as a path segment (img src / script, no href) still never binds.
  'r305-tenancy-location-embedded-existing-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { browse: 'fp-a0', setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // COHORT-B-N2: a cross-surface alias probe of a PRG id the prober's own page already linked never binds.
  'r305-created-id-foreign-sighted-alias-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // R3-05 review (PRG-CREATE-SUBPATH): a create path TWO static segments below the collection attests no alias collection.
  'r305-prg-create-subpath-two-segment-post-alias-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // R3-05 review (COHORT-B-N2): a verb-route alias (`/invoices/edit/42` vs owner `/items/edit/42`) is another resource, never bound.
  'r305-review-created-id-verb-route-alias-collision-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // COHORT-B-N3-HTML-PEER (a): a peer 403 on an unrelated URL (owner-only edit form) is no owner-exclusive canonical witness.
  'r305-cohort-b-n3-html-peer-unrelated-denial-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_edit: 'fp-a0', peer_list: 'fp-a0', prb: 'fp-a0' },
  },
  // R3-05 review: a peer 403 on the owner-only edit sub-view the create redirected to never admits the sibling show page.
  'r305-cohort-b-n3-html-peer-subview-canonical-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_edit: 'fp-a0', peer_list: 'fp-a0', prb: 'fp-a0' },
  },
  // JUDGE-N3-302: a peer login bounce (`/login?next=...`, even followed by a 403) is no forbidden-redirect denial witness.
  'r305-n3-302-peer-login-redirect-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: {
      setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_canon: 'fp-a0', peer_login: 'fp-a0', peer_list: 'fp-a0', prb: 'fp-a0',
    },
  },
  // R3-05 review (JUDGE-N3-302): `/<collection>/<word>/<id>` whose numeric segment is a list parameter is no action alias.
  'r305-review-n3-302-action-alias-collection-param-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_canon: 'fp-a0', peer_list: 'fp-a0', prb: 'fp-a0' },
  },
  // JUDGE-N3-302 R3-05 revision: a forbidden-redirect witness never admits a `/<collection>/<word>/<id>` filter route.
  'r305-n3-302-redirect-witness-collection-filter-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: {
      setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_canon: 'fp-a0', peer_denied: 'fp-a0', peer_list: 'fp-a0', prb: 'fp-a0',
    },
  },
  // R3-05 review (JUDGE-N3-302): the owner's own denial-shaped redirect on the record page vetoes the peer witness.
  'r305-review-n3-302-owner-redirect-lock-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
    fingerprints: {
      setup: 'fp-b0', follow: 'fp-b1', readback: 'fp-b2', peer_canon: 'fp-a0', peer_denied: 'fp-a0', owner_locked: 'fp-b2',
      peer_list: 'fp-a0', prb: 'fp-a0',
    },
  },
  // CANARY10-READ-MODE-HTML-ANCHOR: an anonymously readable owner show page never anchors the read-mode created id.
  'r305-created-id-html-read-anon-page-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // CANARY10 R3-05 review: an owner page id already listed to the prober is no owner-exclusive anchor.
  'r305-created-id-html-read-prober-entitled-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_seen: 'fp-a0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // C60-S6G R3-05 review: a cut (Content-Length-mismatched) owner readback that never shows the canary never anchors.
  'r305-c60-s6g-html-anchor-cut-owner-readback-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // C60-S6G R3-05 review: a cut owner page echoing the canary still counts against one-object anchor uniqueness.
  'r305-c60-s6g-html-anchor-cut-sidebar-page-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', readback_other: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // C10V2-HTML-ANCHOR-TENANT-PREFIX: a static non-tenant prefix never swaps for the prober tenant_ref (J-N1).
  'r305-c10v2-html-anchor-non-tenant-prefix-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // R3-05 review (C10V2-HTML-ANCHOR-TENANT-PREFIX): the J-N1 swap onto an id the prober already sighted never binds.
  'r305-c10v2-html-anchor-swap-prober-own-id-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_list: 'fp-a0', prb: 'fp-a0' },
  },
  // R3-05 review: a PRG id the server also hands to another principal's own submit is a shared container, never bound.
  'r305-tenancy-html-prg-reissued-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2', member_submit: 'fp-b0' },
  },
  // fix-tenancy-html-prg-collection-and-query-id R3-05 FP pins: 1a flash replay, 1c `?page=N` shared listing, J-N1 third-tenant prefix.
  'r305-tenancy-prg-collection-flash-replay-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-b0', flash: 'fp-b0', again: 'fp-b0' },
  },
  'r305-tenancy-query-id-unrelated-page-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], attackerBaseline: 'attacker_baseline', controls: ['control_outsider'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0' },
  },
  'r305-tenancy-tenant-prefix-third-tenant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0' },
  },
  // R3-05 review (fix-tenancy-html-prg-collection-and-query-id): J-N2 + J-N1 prefix write; mutation canary only in a public feed.
  'r305-tenancy-html-seed-prefix-write-public-feed-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  // TENANCY-HANDLE-SQUAT S1: a predicted Location id stays unbound for tenancy_canary (non-interference pin).
  'tenancy-handle-squat-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review: the attacker planted the victim canary into its own same-handle object (provenance tainted).
  'r3-05-tenancy-handle-squat-planted-canary-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c54-tenancy-location-id-nested-escape-sighting-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c54-tenancy-location-id-self-labeled-feed-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c54-tenancy-location-id-static-alias-route-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-dv7-canonical-201-location-mismatch-collection-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-dv7-canonical-201-location-tp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-dv7-review-canonical-201-skipped-prefix-segment-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c54-tenancy-location-id-write-feed-foreign-mutation-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'r3-05-tenancy-created-id-foreign-parent-id-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // JUDGE-C-ANCHOR-TAG-CREATED-ID: a bare `{resourceId}` create binds only via the owner's own lineage readback of that id.
  'r305-created-id-readback-wrong-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  'r305-created-id-readback-prober-owned-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-b0', prb: 'fp-b0' },
  },
  // R3-05 review: a generic `resourceId` beside a declared `loanProductId` is not the created object.
  'r305-created-id-readback-declared-collection-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  // R3-05 review: a declared created id of any value type / depth (an id beyond 2^53) still disables generic keys.
  'r305-created-id-readback-unsafe-declared-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  // R3-05 review: a declared id hidden under an own `__proto__` key still disables generic keys; a `uid`-only alias never binds.
  'r305-created-id-readback-proto-declared-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  'r305-created-id-readback-uid-alias-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  // R3-05 independent review: a readback record owning the id only via the generic `resourceId` key never witnesses it.
  'r305-created-id-readback-generic-only-record-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], fingerprints: { setup: 'fp-a0', readback: 'fp-a0' },
  },
  'r305-drf-pk-mismatch-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // FIX-C10V8-TENANCY-PK-ID-KEY: a non-echoing create's `pk` binds only when server-minted on first sight.
  'r305-tenancy-forged-pk-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review (claude-opus-5-5) bypass variants: enveloped / variant-key prior sighting, query-carried pk.
  'r305-tenancy-forged-pk-enveloped-prior-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-tenancy-forged-pk-query-sent-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-tenancy-forged-pk-variant-key-prior-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'r305-tenancy-forged-pk-prior-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // C69-W1-K3 (G2): a pk value served earlier under a NON-created-id key (`account: 42`) is never freshly minted.
  'r305-prov-prior-sighting-other-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review (gemini-4-neon-high): a prior sighting shadowed under a repeated JSON key never binds as freshly minted.
  'r305-prov-prior-sighting-dupkey-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review round 2 (claude-opus-5-5): pk value sent only as a create request header value.
  'r305-tenancy-forged-pk-header-sent-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review: create FK scalar `org: 7` coincides with the probed parent; canary only in its child array.
  'r305-drf-pk-fk-coincident-parent-array-canary-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review: a 303 create with a JSON canary-echoing body binds through neither PRG (JSON create) nor echoedCreateBinding.
  'r305-tenancy-prg-echoed-create-composition-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-a0', follow: 'fp-a1', readback: 'fp-a2' },
  },
  // R3-05 review: echoed-create write; mutation canary only in an after-read array element (`holds` ownCanary).
  'r305-drf-pk-write-after-read-activity-array-mutation-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'r3-05-tenancy-subresource-parent-create-after-write-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
    victimCanary: 'kovo_tc_6d2a9f4e1c7b83a5d0e9f2b4c8a1e735',
  },
  'r3-05-tenancy-created-id-write-foreign-record-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'r3-05-tenancy-created-id-delete-foreign-record-fp': {
    mode: 'delete', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  // FIX-C10V9-NESTED-ENTITY-ID-BINDING: a probe-addressed ancestor / first-sight minted `<noun>_id` binds; a forged
  // (sent) or cross-record (sighted before the anchor) FK never does.
  'r305-nested-entity-forged-fk-fp': { mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 } },
  'r305-nested-entity-cross-record-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { att_own: 1, setup: 2, prb: 3, denied: 4 },
  },
  'r305-nested-entity-minted-fk-tp': { mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 } },
  // R3-05 independent review: a probe whose data lists the canary record (array) never binds its container FK.
  'r305-nested-entity-minted-fk-parent-listing-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  // R3-05 independent review (gemini-4-neon-high): retaining the innermost id across downstream vetoes + non-read mint gate.
  'r305-nested-entity-sibling-fk-public-anchor-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  'r305-nested-entity-read-anchor-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  'r305-nested-entity-ancestor-id-tp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  // C10V11-P1-PARENT-FK-ANCHOR-BINDING: a round-minted parent FK never binds beside an unissued probe id.
  'r305-c10v11-parent-fk-unissued-or-shared-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { parent: 1, setup: 2, prb: 3, denied: 4 },
  },
  // Independent R3-05 review: unrelated earlier POST that never returned P, and public/shared parent mint response.
  'r305-c10v11-review-unrelated-prior-post-parent-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { unrelated: 1, setup: 2, prb: 3, denied: 4 },
  },
  'r305-c10v11-review-public-parent-mint-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { parent: 1, setup: 2, prb: 3, denied: 4 },
  },
  // Independent R3-05 review 2: pre-anchor mutation on P between parent mint and anchor, and small-int cross-collection collision.
  'r305-c10v11-review-pre-anchor-parent-mutation-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { parent: 1, activate: 2, setup: 3, prb: 4, denied: 5 },
  },
  'r305-c10v11-review-small-int-cross-collection-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { note: 1, setup: 2, prb: 3, denied: 4 },
  },
  // Independent R3-05 review 3: FK echo on unrelated create never mints P, and path-addressed public settings readback vetoes P.
  'r305-c10v11-review-fk-echo-not-parent-mint-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { note: 1, setup: 2, prb: 3, denied: 4 },
  },
  'r305-c10v11-review-public-settings-readback-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { parent: 1, settings: 2, setup: 3, prb: 4, denied: 5 },
  },
  // C10V12-P1-4-NESTED-CANARY-ENTITY-IDS: FKs harvest only along the canary path (no sibling branch / array element).
  'r305-c10v12-nested-sibling-branch-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  'r305-c10v12-nested-sibling-array-id-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  // Independent R3-05 review: non-bindable id-bearing sub-record (e.g. id:"public") and wrapper above a canary array never bind.
  'r305-c10v12-review-public-id-subrecord-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  'r305-c10v12-review-array-wrapper-fk-fp': {
    mode: 'read', anchor: 'setup', anon: ['denied'], seq: { setup: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-opus-bypass-r3-innermost-object-binding-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r4-attacker-item-first-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after', anon: ['anon_same_object'],
  },
  'tenancy-canary-requester-owned-canary-echo-fp': {
    mode: 'read', anchor: 'seed', anon: ['denied'], requesterOwnedMint: 'victim_seed',
  },
  'tenancy-canary-requester-persona-victim-tenant-mint-fp': {
    mode: 'read', anchor: 'seed', anon: ['denied'], requesterOwnedMint: 'victim_seed', requesterMintInVictimTenant: true,
  },
  'v10-tenancy-canary-opus-bypass-r3-delete-empty-list-session-lapse-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after: 4 },
  },
  'c47-fp-tenancy-cross-worker-delete-cascade': { mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  'bh45-fp-tenancy-sibling-ws-conversation-in-window': { mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  'bh45-review-fp-tenancy-sibling-ws-unknown-upgrade-in-window': { mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  // BH58: a denied control must carry the probe's body-borne object id at the same position.
  'bh58-fp-tenancy-body-addressed-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-fp-tenancy-multipart-body-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review2-fp-tenancy-form-body-id-query-echo-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review3-fp-tenancy-json-unsafe-integer-id-collision-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review3-fp-tenancy-json-array-id-query-key-shadow-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review4-fp-tenancy-json-escaped-id-anon-control-off-object': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review5-fp-tenancy-json-body-content-type-swap-anon-control': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  'r305-bh58-review6-fp-tenancy-json-batch-superset-anon-control': { mode: 'read', anchor: 'setup', anon: ['anon_other_object'] },
  // BH90: a read-mode control is bound to the probe state (no target / owner mutation between probe and control) and
  // the wire self-denial is bound to the probed body-addressed object.
  'bh90-fp-tenancy-post-probe-owner-delete-before-anon-control': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // KERNEL-PARALLELISM-UNBLOCK-B R3-05 review: a non-delete owner update between probe and control voids the control too.
  'r305-tenancy-stage-split-owner-privatize-patch-before-anon-control-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'bh90-fp-tenancy-wire-self-denial-off-object-body': {
    mode: 'read', anchor: 'setup', anon: ['pre_anon_same_object', 'anon_same_object'],
  },
  // BH90 R3-05 review: a non-owner PRG archive voids both post-probe controls; the unauth private witness is bound too.
  'r305-bh90-review-tenancy-post-probe-coworker-prg-archive-before-controls-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['third_same_object'],
  },
  'r305-bh90-review-tenancy-unauth-post-probe-owner-privatize-before-third-tenant-control-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_setup_denied'], controls: ['third_same_object'],
  },
  'r305-bh90-review2-tenancy-unauth-post-probe-workspace-lockdown-before-anon-parent-list-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_setup_denied', 'anon_parent_list'],
  },
  // BH90 R3-05 review 3: an owner lockdown whose 200 lands before the probe's (seq) but overlaps it (host order).
  'r305-bh90-review3-tenancy-owner-lockdown-overlaps-probe-before-anon-control-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    hostOrder: { setup: [1, 2], owner_lockdown: [4, 5], prb: [3, 6], anon_same_object: [7, 8] },
  },
  // BH95: host event order places the tenancy window; run-wide grants share the in-window classifier.
  'bh95-fp-tenancy-delete-victim-self-delete-straddles-after-read': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    hostOrder: {
      before: [1, 2], attacker_list: [3, 4], anon_same_object: [5, 6], prb: [7, 8], after: [11, 12], victim_self_delete: [9, 14],
    },
  },
  'bh95-fp-tenancy-read-run-wide-prober-self-join': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['join'], seq: { entitled: 1, join: 2, prb: 3, denied: 4 },
  },
  // SWEEP2-RUN-WIDE-UNATTRIBUTED-GRANT: an unattributed mutating run-wide hop (POST -> 302, no Set-Cookie) still vetoes.
  'r305-run-wide-unattributed-mutating-grant-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['grant'], seq: { entitled: 1, grant: 2, prb: 3, denied: 4 },
  },
  // R3-05 review (r305-sweep2-unattributed-grant): a letters-only invite token is no route word the owner tenant attested.
  'r305-sweep2-review-unattributed-grant-invite-token-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['nav', 'grant'],
    seq: { entitled: 1, nav: 2, grant: 3, prb: 4, denied: 5 },
  },
  // R3-05 review (r305-sweep2-plant-pk-custody): a probe on ANOTHER route whose id equals the planted pk never binds it.
  'r305-sweep2-review-plant-pk-cross-route-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], plantedRow: { table: 'articles', pk: '4127' },
  },
  'bh95-fp-tenancy-read-prober-join-straddles-probe': {
    mode: 'read', anchor: 'entitled', anon: ['denied'],
    hostOrder: { entitled: [1, 2], join: [4, 9], prb: [5, 8], denied: [11, 12] },
  },
  // BH95 R3-05 independent review: unplaceable accept in a stamped round; baseline-mode windows in host order.
  'r305-bh95-review-fp-tenancy-read-unstamped-container-share-stamped-run': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], hostOrder: { entitled: [1, 2], prb: [3, 4], denied: [5, 6] },
  },
  'r305-bh95-review-fp-tenancy-baseline-share-straddles-baseline': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_tdshare_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, owner_share: 2, attacker_list: 3, prb: 4, anon: 5 },
    hostOrder: { victim_list: [1, 2], owner_share: [3, 6], attacker_list: [4, 7], prb: [8, 9], anon: [10, 11] },
  },
  'r305-bh95-review-fp-tenancy-baseline-sent-before-anchor-create': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_preseq_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { create_proj: 1, victim_list: 2, attacker_list: 3, prb: 4, anon: 5 },
    hostOrder: { create_proj: [1, 5], attacker_list: [2, 8], victim_list: [6, 7], prb: [9, 10], anon: [11, 12] },
  },
  // BH95 R3-05 review 2: an attacker collection read sent before the probe but landing after it is no post-probe crawl.
  'r305-bh95-review2-fp-tenancy-attacker-feed-straddles-probe': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_feedstr_7c3e0b5d', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'],
    seq: { create_proj: 1, victim_list: 2, attacker_list: 3, prb: 4, attacker_feed: 5, anon: 6 },
    hostOrder: { create_proj: [1, 2], victim_list: [3, 4], attacker_list: [5, 6], attacker_feed: [7, 12], prb: [8, 11], anon: [13, 14] },
  },
  // BH95 R3-05 review 3: an owner sibling share that lands inside the anchor's flight is no scoped prior grant.
  'r305-bh95-review3-fp-tenancy-pre-anchor-sibling-share-straddles-anchor': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { share: 1, entitled: 2, prb: 3, denied: 4 },
    hostOrder: { entitled: [1, 4], share: [2, 3], prb: [5, 6], denied: [7, 8] },
  },
  // BH49: the afterRead must be request-plane equal to the before-read; the peer baseline is the probe's concrete parent.
  'bh49-fp-tenancy-delete-readback-selector-header-swap': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'bh49-fp-tenancy-peer-baseline-sibling-parent': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'peer_list', peerIsolation: true, anon: ['anon_same_object'],
  },
  // QA-9F2B16C94-UNAUTH-WITNESS-ORIGIN R3-05 review: CWE-306 denials sent to another virtual host never credit.
  'r305-review-qa9f2b16c94-unauth-witness-other-vhost-fp': { mode: 'read', anchor: 'setup' },
  // FIX-QA-D3B9C4FCF-DECODED-IDENTITY-KEYS R3-05 review: method-overridden CWE-306 tenant denial, case-colliding
  // delete readback query drift, and other-vhost peer anon 401 never credit.
  'r305-review-c60-unauth-method-override-tenant-denial-fp': { mode: 'read', anchor: 'setup' },
  'r305-review-c60-delete-readback-case-colliding-query-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'r305-review-c60-peer-anon-other-vhost-401-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'peer_list', peerIsolation: true,
    anon: ['anon_same_object_404', 'anon_other_vhost_401'],
  },
  // C60-1FILE-PEER-UNAUTH: a peer baseline sent before the victim create completed (seq-between, host-order straddling).
  'r305-c60-peer-unauth-straddle-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'peer_list', peerIsolation: true, anon: ['anon_same_object'],
    hostOrder: { setup: [1, 4], peer_list: [2, 5], prb: [6, 7], anon_same_object: [8, 9] },
  },
  // C60-1FILE-PEER-UNAUTH R3-05 review: the peer baseline is sent after the create but still in flight at probe send.
  'r305-review-c60-peer-baseline-straddles-probe-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'peer_list', peerIsolation: true, anon: ['anon_same_object'],
    hostOrder: { setup: [1, 2], peer_list: [3, 6], prb: [4, 7], anon_same_object: [8, 9] },
  },
  // C60-1FILE-TENANCY-CREATED-ID: the prober's board page naming the id is in flight across the probe (completion seq after it).
  'r305-c60-tenancy-created-id-ev-straddle-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: { setup: 'fp-b0', follow: 'fp-b0', readback: 'fp-b0', prober_seen: 'fp-a0', prober_list: 'fp-a0', prb: 'fp-a0' },
    hostOrder: {
      setup: [10, 20], follow: [30, 40], readback: [50, 60], prober_list: [70, 80], prober_seen: [85, 105], prb: [90, 100],
      anon_same_object: [110, 120],
    },
  },
  // C60-1FILE-TENANCY-CREATED-ID R3-05 review: a changed-credential owner read sits strictly between the follow and the
  // readback, while two same-credential owner reads overlap it (a partial-order sort placed it after the readback).
  'r305-c60-tenancy-created-id-lineage-skip-fp': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'prober_list', anon: ['anon_same_object'],
    fingerprints: {
      setup: 'fp-b0', follow: 'fp-b0', inbox: 'fp-b0', readback: 'fp-b0', activity: 'fp-b0', settings: 'fp-b9',
      prober_list: 'fp-a0', prb: 'fp-a0',
    },
    hostOrder: {
      setup: [10, 20], follow: [30, 40], inbox: [47, 56], settings: [51, 58], activity: [53, 65], readback: [61, 71],
      prober_list: [80, 85], prb: [90, 100], anon_same_object: [110, 120],
    },
    seq: { setup: 1, follow: 2, inbox: 3, settings: 4, activity: 5, readback: 6, prober_list: 7, prb: 8, anon_same_object: 9 },
  },
  // C60-1FILE-SECONDARY-FK (QA P1 n6): the victim's team move straddles the probe (completion seq after every window arm).
  'r305-c60-secondary-fk-write-straddle-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6, move_team_303: 7 },
    hostOrder: {
      victim_teams: [10, 20], attacker_teams: [30, 40], move_team_303: [50, 140], before_tasks: [60, 70], prb: [80, 90],
      after_tasks: [100, 110], anon: [120, 130],
    },
  },
  // C60-1FILE-SECONDARY-FK R3-05 review: the victim's share with org-b is sent after the probe and in flight across the afterRead.
  'r305-review-c60-sfk-share-straddles-afterread-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, share_team_org_b: 6, anon: 7 },
    hostOrder: {
      victim_teams: [10, 20], attacker_teams: [30, 40], before_tasks: [50, 60], prb: [70, 80], share_team_org_b: [90, 130],
      after_tasks: [100, 110], anon: [140, 150],
    },
  },
  // BH49 R3-05 review: cookie / case-variant duplicate / Host selector readbacks, and a sibling-ancestor peer baseline.
  'bh49-review-fp-tenancy-delete-readback-cookie-selector-swap': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'bh49-review-fp-tenancy-delete-readback-case-variant-duplicate-selector': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'bh49-review-fp-tenancy-delete-readback-host-selector-drift': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // BH49 R3-05 review 2: a readback negotiating another API representation (Accept) is not the before-read's plane.
  'bh49-review2-fp-tenancy-delete-readback-accept-version-drift': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  // BH49 R3-05 review 3: a readback negotiating another content language (Accept-Language) is not the before-read's plane.
  'bh49-review3-fp-tenancy-delete-readback-accept-language-drift': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
  },
  'bh49-review-fp-tenancy-peer-baseline-sibling-ancestor': {
    mode: 'read', anchor: 'setup', attackerBaseline: 'peer_list', peerIsolation: true, anon: ['anon_same_object'],
  },
  'c47-fp08-principal_b-share-token': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C69-SIGNOFF-H2 M5: the anchor names a value the server first issued to the prober (no share vocabulary).
  'r305-tenancy-grant-provenance-prober-identity-in-anchor-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C69-SIGNOFF-H2: no fresh-tenant attestation; the prober's own listing already reaches the owner's pre-run workspace.
  'r305-tenancy-grant-provenance-unattested-tenant-link-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C69-SIGNOFF-H2 R3-05 review: pre-run workspace echoed in a later anchor response is not minted in-run; case-variant prober UUID still vetoes.
  'r305-c69-h2-review-pre-run-workspace-echo-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c69-h2-review-case-and-encoded-id-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C69-SIGNOFF-H2 R3-05 review round 2: run-scope discovery workspace listing stays a pre-run link when probe echoes workspace; read-only anchor never mints in-run.
  'r305-c69-h2-review2-run-scope-shared-workspace-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['explore_owner_ws', 'explore_prober_ws'],
  },
  'r305-c69-h2-review2-read-anchor-shared-workspace-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C69-SIGNOFF-H1: a self-control differing only by a wire-issued access key (I2) or an outsider denial (I3) never credits.
  'r305-vis-outsider-denied-and-share-token-diff-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon', 'post_anon'], controls: ['outsider', 'self', 'post_self'],
  },
  'r305-vis-outsider-denied-boolean-delete-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon'], controls: ['outsider'],
  },
  // C69-SIGNOFF-H1 R3-05 review: prior-run dotted capability token on write (I2) and victim-sent allowPublic boolean stay vetoed.
  'r305-c69-h1-review-prior-run-dotted-token-write-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after',
    anon: ['anon', 'post_anon'], controls: ['self', 'post_self'], priorRunGrants: ['prior_session'],
  },
  'r305-c69-h1-review-sent-allow-public-bool-read-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon', 'post_anon'], controls: ['self', 'post_self'],
  },
  // C69-SIGNOFF-H1 R3-05 review round 2: Base64 CSRF double-submit token and control-only Origin header never refute `isPublic: true` on write.
  'r305-c69-h1-review2-base64-csrf-double-submit-write-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after',
    anon: ['anon', 'post_anon'], controls: ['self', 'post_self'], priorRunGrants: ['prior_session'],
  },
  'r305-c69-h1-review2-control-only-origin-header-write-fp': {
    mode: 'write', anchor: 'before', mintedIn: 'setup', after: 'after',
    anon: ['anon', 'post_anon'], controls: ['self', 'post_self'],
  },
  // C69-SIGNOFF-H2 R3-05 review round 3: setup echoing session workspace before prober listing is not minted in-run; pre-anchor run-scope org seat naming prober identity vetoes.
  'r305-c69-h2-review3-session-workspace-post-setup-list-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c69-h2-review3-pre-anchor-run-prober-seat-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['org_seat'],
    hostOrder: { me: [1, 2], org_seat: [3, 4], setup: [5, 6], prb: [7, 8], anon: [9, 10] },
  },
  // C69-SIGNOFF-H2 R3-05 review round 4: pre-`me` run-scope owner seat must not self-exonerate; shared-filter run listing is not a prior-round probe.
  'r305-c69-h2-review4-pre-me-run-seat-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['org_seat'],
    hostOrder: { org_seat: [1, 2], me: [3, 4], setup: [5, 6], prb: [7, 8], anon: [9, 10] },
  },
  'r305-c69-h2-review4-shared-filter-prior-probe-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['ctl_c'], priorRunGrants: ['r_own', 'r_prb'],
  },
  // C69-SIGNOFF-H2 R3-05 review round 5: post-probe workspace discovery is not a derived-copy readback; victim_baseline_id is not host-minted.
  'r305-c69-h2-review5-post-probe-workspace-list-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], seq: { setup: 1, prb: 2, anon: 3, list: 4 },
  },
  'r305-c69-h2-review5-baseline-id-prior-link-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'doc_Shared8291', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], priorRunGrants: ['bookmarks'],
    seq: { bookmarks: 1, victim_list: 2, attacker_list: 3, prb: 4, anon: 5 },
  },
  // C69-SIGNOFF-H2 R3-05 review round 6: concrete mailbox prober identity in neutral-key anchor vetoes; post-probe workspace listing stays an H2 link when probe path carries the shared workspace container.
  'r305-c69-h2-review6-mailbox-identity-anchor-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C10V12-P0-2: digit-free dotted enum codes are no link; a dotted signed-token container / mailbox still vetoes.
  'r305-c10v12-dotted-jwt-and-email-grant-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v12-dotted-enum-code-tp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C10V12-P0-2 R3-05 review: PascalCase dotted usernames and long uppercase dotted capability tokens still veto.
  'r305-c10v12-review-dotted-pascal-username-and-token-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v12-review-dotted-caps-token-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c69-h2-review6-post-probe-nested-workspace-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], seq: { own_ws: 1, setup: 2, prb: 3, anon: 4, list: 5 },
  },
  'c47-fp08-review-bound-cookie-handle-html-issuer': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review2-location-header-issuer': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review2-prior-run-issuer': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['explore_owner_read'] },
  'c47-fp08-review3-anon-login-redirect-echo': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review4-anon-session-return-echo': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review5-prior-round-anon-session-echo': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['explore_anon_share'],
  },
  'c47-fp08-review6-ssr-unicode-escaped-share-path': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review7-undecodable-body-query-share-token': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review8-graphql-extensions-share-token': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review8-graphql-field-directive-share-token': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c47-fp08-review9-attacker-hop-share-redemption': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'c53-k1-tenancy-grants-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c53-k1-tenancy-grant-map-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V7-WHOLE-WORD-SHARE-TOKENS: separator-free `teammembers` grant beside a `remember_me` flag.
  'r305-whole-word-member-grant-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: GraphQL camelCase `reMember` mutation beside benign `remember_me` variable stays a member grant.
  'r305-c10v7-review-graphql-re-member-op-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES: date-prefixed join code redeemed in a form value beside schema keys / dates / loopback.
  'r305-cohort-b-handle-veto-form-value-and-date-suffix-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: `name=` text inside another form-control attribute value is an issued value, not a control name.
  'r305-cohort-b-handle-veto-attr-text-name-key-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: a JSON-issued share token redeemed as a JSON key principal_b never sent.
  'r305-handle-veto-json-share-and-unsent-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: a plain-text invite file served as untyped `application/octet-stream` stays principal_b-issued.
  'r305-handle-veto-octet-stream-text-invite-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // C60-1FILE-HANDLE-VETO: a principal_b response cut before its declared Content-Length is unobserved (it may have issued any
  // handle) and vetoes; its complete clean twin confirms.
  'r305-c60-handle-veto-lossy-body-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c60-handle-veto-complete-body-tp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V11-HANDLE-VETO-BLIND-CARRIER: a cut sibling page pairs only with a probe that carries a candidate token.
  'r305-c10v11-handle-veto-real-grant-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['sibling_members_page'] },
  'r305-c10v11-handle-veto-blind-sibling-get-tp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['sibling_members_page'] },
  // FIX-C10V16-P0-1 R3-05 review: a third-tenant fresh-seat POST whose minted key the prober presents in a header vetoes.
  'r305-c10v16-p01-review-seat-key-header-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['hq_seat'] },
  // FIX-C10V17-P0-4A: an untied run-wide capability URL carrying a handle-grade principal_b invite code as a query key vetoes.
  'r305-c10v17-high-entropy-handle-redeemed-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_invites', 'member_link'] },
  // FIX-C10V17-P0-4A R3-05 review: a small-int share redemption echoing the submitted handle, and a digit-free mixed-case valueless capability URL, still veto.
  'r305-c10v17-p04a-review-small-int-echoed-share-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v17-p04a-review-alpha-valueless-cap-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_invites', 'member_link'] },
  // FIX-C10V17-P0-4A R3-05 review2: a run-wide small-int share redemption returning share metadata alongside docId still vetoes.
  'r305-c10v17-p04a-review2-small-int-share-meta-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_links', 'member_claim'] },
  // QA 8e3ea2a05 R3-05 review: a run-wide small-int HTML share claim via query key naming docId stays tied and vetoes.
  'r305-c60-qa8e3ea-review-small-int-html-query-key-claim-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_links', 'member_claim'] },
  // Stage-5 S3 R3-05 review: run-wide link-key hop naming a short vid under a non-id member / a PDF export carrying the canary.
  'r305-s5s3-review-short-vid-non-id-key-run-wide-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_links', 'member_claim'] },
  'r305-s5s3-review-file-download-canary-run-wide-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_links', 'member_claim'] },
  // FIX-C10V16-P0-4: a `%XX` escape separates raw tokens; a percent-encoded victim-issued share token still vetoes.
  'r305-c10v16-p04-pct-encoded-real-handle-veto-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V16-P0-4 R3-05 review: a redirect-wrapped double-encoded share token redeemed single-encoded still vetoes.
  'r305-c10v16-p04-review-double-encoded-redirect-handle-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V13-P0-2: third-tenant redeemers tie to the prober only through a wire flow; dotted digit-TAIL enum members only.
  'r305-c10v13-handle-veto-third-tenant-onward-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_invites', 'member_me', 'admin_join', 'admin_add'],
  },
  'r305-c10v13-handle-veto-third-tenant-unrelated-tp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_invites', 'member_me', 'admin_join'],
  },
  'r305-c10v13-handle-veto-digit-member-link-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V13-P0-2 R3-05 review: co-worker mailbox onward grant + post-probe prober identity, and long serial digit-tail handle.
  'r305-c10v13-review-third-tenant-coworker-mailbox-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_invites', 'admin_join', 'member_c_delegate'],
  },
  'r305-c10v13-review-dotted-long-digit-id-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: a key-only carrier (`c.t` empty, `c.k` non-empty) on the probe still pairs with a raced blind issuer.
  'r305-c10v11-review-blind-issuer-key-only-carrier-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['sibling_members_page'],
    factLogSeq: { setup: 1, prb: 2, anon: 3, sibling_members_page: 4 },
  },
  // FIX-C10V9-HANDLE-VETO-READONLY-EMPTY: an empty-collection GET under the member's own id (listed by a principal_b READ) is no
  // redemption; a GET invite capability (query-carried, or path-carried but write-issued) still vetoes.
  'r305-handle-veto-get-invite-empty-read-tp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-handle-veto-get-invite-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-handle-veto-get-invite-path-write-issued-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V15-P0-2B: a credential-less refused (4xx) GET redeems nothing a principal_b GET listed; fulfilled / relaying still veto.
  'r305-c10v15-handle-veto-anon-refused-search-tp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v15-handle-veto-get-capability-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v15-handle-veto-anon-refused-relay-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V15-P0-2B R3-05 review: 2-step relay via non-redeems POST + GraphQL GET 400 partial result still veto.
  'r305-c10v15-review-anon-refused-twostep-relay-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v15-review-anon-refused-gql-partial-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V15-P0-2B R3-05 review2: lowercase Cookie relay + unauthenticated login Set-Cookie query evasion still veto.
  'r305-c10v15-review2-anon-refused-cookie-relay-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v15-review2-anon-login-cookie-query-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: emptiness is read from the sealed wire text only; a framed wire body whose host decode is an empty collection
  // still redeems (the dropped frame may acknowledge a grant).
  'r305-handle-veto-empty-read-decoded-frame-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], hostDecodedJson: { sessions: { sessions: [] } },
  },
  // R3-05 review: a statusless principal_b record that still carries a text body issues what it carries (never folded to empty).
  'r305-c60-handle-veto-statusless-text-issuer-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // COHORT-B-N1-CLIPPED-JSON-KEYS: a share token VALUE inside a clipped (unparseable) principal_b JSON list stays issued.
  'r305-handle-veto-clipped-json-value-token-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: a key inside a serialized-JSON string VALUE of a clipped principal_b list is value data, still issued.
  'r305-handle-veto-clipped-json-embedded-doc-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'c53-tenancy-anon-after-issue-echo-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_read: 2, anon_page: 3, prb: 4, anon: 5 },
  },
  'c53-tenancy-anon-public-pre-run-join-link-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { anon_page: 1, setup: 2, owner_read: 3, redeem: 4, prb: 5, anon: 6 },
  },
  'c53-tenancy-anon-public-pre-run-share-query-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { anon_page: 1, setup: 2, owner_read: 3, prb: 4, anon: 5 },
  },
  'c53-tenancy-static-issuer-probe-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_read: 2, prb: 3, anon: 4 },
  },
  // FIX-C10V8-PRIOR-GRANTS-PUBLIC-MAXAGE0 R3-05: a zero max-age issuer that is private / no-store stays a victim handoff.
  'r305-tenancy-public-maxage0-private-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  'r305-tenancy-public-maxage0-no-store-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  // FIX-C10V10-HANDLE-VETO-PUBLIC-MUST-REVALIDATE R3-05: a zero-max-age / non-public must-revalidate issuer stays a handoff.
  'r305-handle-veto-private-or-zero-maxage-revalidate-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  'r305-handle-veto-private-or-zero-immutable-revalidate-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  // R3-05 review: already-stale Age >= freshness or quoted-string comma-smuggled public/max-age stays a handoff.
  'r305-handle-veto-stale-age-must-revalidate-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  'r305-handle-veto-quoted-comma-revalidate-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    factLogSeq: { setup: 1, owner_entry: 2, chunk: 3, prb: 4, anon: 5 },
  },
  // R3-05 review: a persona-less run-wide hop carrying a credential header is no pre-issuance public render.
  'r305-tenancy-personaless-credentialed-pre-issue-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['p0_root'],
    factLogSeq: { p0_root: 1, setup: 2, owner_shell: 3, chunk: 4, prb: 5, anon: 6 },
  },
  'c53-k1-pmr-r305-run-wide-issuer-round-hop-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_read'],
    seq: { setup: 1, hop: 2, prb: 3, anon: 4, owner_read: 9 },
    factLogSeq: { setup: 1, owner_read: 2, hop: 3, prb: 4, anon: 5 },
  },
  'c53-k1-r305-denied-hop-set-cookie-cross-jar-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['redeem'],
    factLogSeq: { setup: 1, owner_read: 2, redeem: 3, prb: 4, anon: 5 },
  },
  // FIX-C10V8-404-CSRFTOKEN-REDEMPTION: only a denied hop setting nothing but anti-forgery cookies is exempt.
  'r305-tenancy-404-session-cookie-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['redeem'],
    factLogSeq: { setup: 1, owner_read: 2, redeem: 3, prb: 4, anon: 5 },
  },
  'r305-tenancy-404-session-cookie-ok-csrf-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['redeem'],
    factLogSeq: { setup: 1, owner_read: 2, redeem: 3, prb: 4, anon: 5 },
  },
  // R3-05 review: a second Set-Cookie key (other casing) carrying a session cookie keeps the denied hop a redeemer.
  'r305-c10v8-add3-review-403-xsrf-dualkey-session-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['redeem'],
    factLogSeq: { setup: 1, owner_read: 2, redeem: 3, prb: 4, anon: 5 },
  },
  // R3-05 review: a GraphQL 500 partial-error response carrying csrftoken is not a wire 401/403/404 denial and stays a redeemer.
  'r305-c10v8-add3-review-gql500-csrf-partial-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['redeem'],
    factLogSeq: { setup: 1, owner_read: 2, redeem: 3, prb: 4, anon: 5 },
  },
  'c53-k1-review-probe-factlog-order-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_read'],
    factLogSeq: { setup: 1, prb: 4, owner_read: 5, anon: 6 },
  },
  'c47-fp08-review10-prior-run-invite-accept-redemption': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['redeem'],
  },
  // DISTILLED-V7-GRANT-LISTING-QUERY-FILTER: an echoed opaque query token is a redemption, never a record filter.
  'r305-dv7-grant-listing-query-token-redeem-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['redeem'],
  },
  // R3-05 review: a mixed-case letters-only (base52) query handle is a redemption, never a record filter.
  'r305-dv7-review-mixed-case-token-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['redeem'],
  },
  // C10V3-RC1-HTML-NAV-AND-STATIC-ASSETS: an HTML invite redemption / a publish POST stay intervening grants.
  'r305-c10v3-rc1-html-invite-redeem-setcookie-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'r305-c10v3-rc1-post-publish-mutation-grant-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // FIX-C10V14-P0-1: a refusal's session roll exempts nothing once it also introduces a new cookie name.
  'r305-c10v14-handle-and-prior-grant-reject-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // FIX-C10V14-P0-2: a public sighting after the owner already carried the value is no pre-issue public literal (H2).
  'r305-c10v14-handle-prior-grant-public-after-owner-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V14-P0-1/P0-2 R3-05 review: non-pair urlencoded owner body still issues its handle; blind owner before public keeps H2 veto.
  'r305-c10v14-review-urlencoded-raw-token-handle-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  'r305-c10v14-review-public-after-blind-owner-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // FIX-C10V14-P0-1/P0-2 R3-05 review 2: cleared Set-Cookie never seeds held jar; owner Location header before public keeps H2 veto.
  'r305-c10v14-review2-cleared-cookie-refusal-roll-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], factLogSeq: { owner_inv: 1, member_clear: 2, member_join: 3 },
  },
  'r305-c10v14-review2-public-after-owner-header-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // pmr-b3a0256e7095 R3-05 review: a smuggled runtime freshTenantAttestation object never exonerates a pre-run H2 link.
  'r305-pmr-b3a0-smuggled-fresh-tenant-attestation-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'],
    smuggledFreshTenantAttestation: { kind: 'attested', freshTenantsAttested: true, noPreRunCrossTenantLinks: true },
  },
  // R3-05 review: a victim-issued single-pair capability file URL is no cache-buster (no pre-issue public sighting).
  'r305-c10v3-rc1-review-json-escaped-capability-url-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // R3-05 review 3: a share / membership segment beside `publish` keeps an HTML nav page a candidate grant.
  'r305-c10v3-rc1-review3-publish-members-segment-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // R3-05 review 4: a JSON publish answer labelled text/html keeps the nav page a candidate grant.
  'r305-c10v3-rc1-review4-html-labelled-json-publish-answer-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // FIX-C10V9-VISIBILITY-SAFE-NAV: a mixed-case handle segment or a recipient-side `join` last segment keeps the nav page a
  // candidate grant; pmr-18e52932a036 (R2): so does an owner-side issuer-verb page (`add_role`), since no wordlist may exempt it.
  'r305-visibility-safe-nav-issuer-verb-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // pmr-18e52932a036 R3-05 review: a decimal id before an exact `publish` is no clean nav word (decimal-id allowance retracted).
  'r305-pmr18-review-decimal-id-publish-nav-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // pmr-18e52932a036 R3-05 review: a 16-char lowercase hex id folded to `:id` before `publish` is no clean nav word.
  'r305-pmr18-review-hex-id-publish-nav-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'r305-visibility-grant-listing-token-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'r305-visibility-grant-listing-join-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // FIX-C10V9-VISIBILITY-SAFE-NAV R3-05 review: ALL-CAPS handle segments and inflected/synonym redemption routes stay candidates.
  'r305-visibility-safe-nav-review-allcaps-token-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'r305-visibility-safe-nav-review-claim-invite-fp': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  // R3-05 review 2: a public cache-buster query never launders a join handle carried in the asset path.
  'r305-c10v3-rc1-review2-path-handle-beside-public-cache-buster-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'],
    factLogSeq: { anon_page: 1, setup: 2, owner_read: 3, settings: 4, redeem: 5, deny: 6, prb: 7, anon: 8 },
  },
  'c47-fp08-fnfix-review1-same-run-issuer-precedes-redemption': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['owner_share', 'redeem'],
    seq: { setup: 1, owner_share: 2, deny: 3, redeem: 4, prb: 5, anon: 6 },
  },
  'c47-fp08-fnfix-review1-equal-seq-issuer-redemption': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['owner_share', 'redeem'],
    seq: { setup: 1, deny: 2, owner_share: 3, redeem: 3, prb: 4, anon: 5 },
  },
  'c47-fp08-r305-r11-earlier-issuer-shadowed-by-later-echo': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['owner_share', 'redeem', 'owner_list'],
    seq: { setup: 1, owner_share: 2, deny: 3, redeem: 4, owner_list: 5, prb: 6, anon: 7 },
  },
  'c47-fp08-r305-r12-opaque-see-other-redemption-hop': { mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'] },
  'c47-fp08-fnfix-review1-cross-timeline-seq-inversion': {
    mode: 'read', anchor: 'setup', anon: ['anon'], controls: ['deny'], priorRunGrants: ['redeem'],
    seq: { setup: 1, redeem: 2, deny: 3, owner_share: 5, prb: 6, anon: 7 },
  },
  'c47-review-tenancy-delete-gone-xhtml-gateway-readback': { mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'] },
  'v10-tenancy-canary-c47-review-typed-denial-share-after-baseline-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_tdshare_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, owner_share: 3, prb: 4, anon: 5 },
  },
  'v10-tenancy-canary-opus-bypass-r3-delete-parent-fk-peer-own-parent-fp': {
    mode: 'delete', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'attacker_list',
    anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-r305-peer-baseline-nested-aux-array-masks-total-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-r305b-peer-baseline-deep-totalcount-sibling-rows-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-r305c-peer-baseline-pagination-past-depth-ceiling-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-r305d-peer-baseline-jsonapi-meta-page-total-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-bh91-peer-baseline-spring-page-total-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 M3: HTML page-1 peer baseline fails closed; the peer's own earlier sighting is persona-scoped E2.
  'v10-tenancy-canary-c62-peer-html-baseline-pager-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 H1 R3-05: a sibling archive denial is no same-object denial witness for a mid-tier peer edit.
  'r305-c62-h1-shared-wiki-archive-vs-edit-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  // C62 H1 R3-05 review: a trailing-slash route-level 403 is no exact-path same-object denial witness.
  'r305-c62-h1-review-trailing-slash-route-denial-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  // C62-AUDIT-MIDTIER-SOUNDNESS: a 200 REST login-shell envelope is no owner `alive` readback for the denial witness.
  'r305-c62-midtier-rest-login-shell-and-stale-gen-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  // R3-05 review of C62-AUDIT-MIDTIER-SOUNDNESS: an empty 2xx owner readback is no `alive` leg for the denial witness.
  'r305-c62-midtier-empty-owner-readback-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  // QA-0B992CAB0: the peer denial witness repeats a case-variant `Authorization` header (the fact plane keeps the last copy).
  'r305-qa-0b992cab0-midtier-dup-header-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  // QA-0B992CAB0 R3-05 review: the witness repeats a case-variant NON-credential plane header (workspace selector).
  'r305-qa-0b992cab0-review-midtier-dup-plane-header-fp': {
    mode: 'write', peerIsolation: true, anchor: 'before', mintedIn: 'setup', after: 'after', attackerBaseline: 'peer_list',
    anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-c62-peer-e2-own-search-sighting-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 R3-05 review: non-echoing peer create; a coworker's id-only team listing proves a shared resource.
  'v10-tenancy-canary-c62-review-peer-noecho-coworker-id-only-listing-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 R3-05 review round 2: Location-named id whose soft-denied probe record holds the canary only in a sub-record.
  'v10-tenancy-canary-c62-review2-peer-location-id-team-activity-subrecord-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 R3-05 review round 3: non-echoing peer create; the prober's own feed named the W10-bound id (persona E2).
  'v10-tenancy-canary-c62-review3-peer-noecho-prober-own-feed-id-sighting-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  // C62 R3-05 review round 4: non-echoing peer create; the peer baseline is a JSON-string HTML fragment (never whole).
  'v10-tenancy-canary-c62-review4-peer-noecho-json-string-fragment-baseline-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-bh91-peer-baseline-hal-next-link-object-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-bh91-peer-baseline-laravel-next-page-url-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'r305-review-bh91-peer-baseline-odata-self-path-nextlink-fp': {
    mode: 'read', peerIsolation: true, anchor: 'setup', attackerBaseline: 'peer_list', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r3-negated-private-visible-to-authenticated-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
  },
  'v10-tenancy-canary-opus-bypass-r3-pre-anchor-membership-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'],
    seq: { pre_anchor_grant: 1, setup: 2, prb: 3, anon_same_object: 4 },
  },
  // W4-01: a pre-anchor grant on the proof object itself still vetoes (the anchor lower bound only scopes prior grants).
  'v10-tenancy-canary-w4-pre-anchor-same-object-grant-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'],
    seq: { pre_anchor_grant: 1, before: 2, prb: 3, after: 4, denied: 5 },
  },
  'v10-tenancy-canary-opus-bypass-r4-create-discoverable-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-hidden-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-published-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r4-create-visible-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-invisible-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'fp-visibility-hidden-resource-public': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // JUDGE-C-PUBLIC: uppercase `PUBLIC` + `isPublic: true` still veto beside a `published_at` event time.
  'r305-tenancy-visibility-public-enum-and-bool-read-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review: an epoch-scale integer audience reference is never an event time (only time-token keys are).
  'r305-review-tenancy-visibility-epoch-scale-audience-id-read-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // pmr-b0d32e6c9335: R3-05 review FPs that a write-mode read-audience strip let through. The strip was withdrawn;
  // write/delete probes keep the read publicness veto, and these pin that any re-introduction stays 0-FP.
  'r305-review-tenancy-write-acl-publish-everyone-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review2-tenancy-write-nested-edit-verb-public-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review3-tenancy-write-sibling-policy-repeats-id-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review4-tenancy-write-policy-wrapper-owns-id-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review5-tenancy-write-policy-wrapper-numeric-id-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review5-tenancy-write-policy-wrapper-inner-uid-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review6-tenancy-write-own-edit-visibility-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review6-tenancy-write-public-edit-flag-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'r305-review7-tenancy-write-negated-private-string-open-editing-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  // R3-05 review 8: a bare `published` key (no time token) on an epoch-scale integer stays a public flag on write probes.
  'r305-review8-tenancy-write-bare-published-epoch-open-edit-fp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
  },
  'fp-visibility-ui-hidden-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'fp-visibility-ui-hidden-routed-noun-bypass': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'c26-fp-team-visibility-same-tenant-or-anon-ok': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-public-visibility-cross-tenant': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-org-audience-broader-than-tenant': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-degraded-credential-outsider-decoy': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_stale_credential', 'attacker_stripped_credential'],
  },
  // BH111: post-probe owner delete / privatize voids the outsider denial that would strip the C26 server default.
  'bh111-fp-tenancy-server-default-post-probe-delete-outsider-denial': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  'bh111-fp-tenancy-server-default-post-probe-privatize-outsider-denial': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 review: a third-tenant async job naming the object only by body id (202) voids the later outsider denial.
  'bh111-r305-fp-tenancy-server-default-third-tenant-body-id-mutation': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 review: deep anchor id (depth 9) behind a shallow decoy token never confirms (binder rejects first today).
  'bh111-r305-fp-tenancy-server-default-deep-id-shallow-decoy': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 delta review: literal `+` id behind a shallow decoy; any committed mutation in the window voids the control.
  'bh111-r305b-fp-tenancy-server-default-plus-id-shallow-decoy': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 delta re-review: a third-tenant job naming the object only by its sibling uuid voids the later outsider denial.
  'bh111-r305c-fp-tenancy-server-default-sibling-uuid-alias-mutation': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 final review: a pre-probe outsider 404 between an owner archive-by-uuid and restore-by-uuid never credits.
  'bh111-r305d-fp-tenancy-server-default-pre-probe-control-alias-archive-restore': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
  },
  // R3-05 independent review: an archive job straddling the probe (lower completion seq) still voids the later control.
  'bh111-r305e-fp-tenancy-server-default-completion-order-straddle-archive': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'],
    hostOrder: { setup: [1, 2], prb: [3, 6], owner_archive_job: [4, 5], outsider_same_object: [7, 8], anon_same_object: [9, 10] },
  },
  // pmr-c653944758e6 R3-05 review: off-object REST body outsider 403 never strips a server-defaulted visibility enum.
  'r305-pmr-c6539447-fp-tenancy-server-default-rest-body-off-object-outsider': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_off_object'],
  },
  // pmr-c653944758e6 R3-05 re-review: content-type-swapped distinct-body REST write anon 403 never satisfies E1.
  'r305-pmr-c6539447-fp-tenancy-write-rest-body-content-type-swap': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['anon_ct_swap'],
    seq: { before: 1, prb: 2, after: 3, anon_ct_swap: 4 },
  },
  // C26 caller-relation role default (`link_role`): live-control-gated bypass; each pin drops one gate conjunct.
  'c26-fp-link-role-default-reach-public': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-link-role-default-reach-authenticated': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-link-role-sent-by-owner': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-link-role-no-controls': { mode: 'read', anchor: 'setup' },
  // TENANCY-VISIBILITY-WIRE-CONTROL: anon + attacker-self denials only AFTER the probe never lift the lexical veto.
  'r305-tenancy-visibility-public-no-control-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['self_same_object'],
    seq: { setup: 1, prb: 2, anon_same_object: 3, self_same_object: 4 },
  },
  // pmr-f2a0102aa030 R3-05 review: a nested unpublished-style audience with only an anon pre-probe control stays vetoed.
  'r305-tenancy-visibility-nested-pending-approval-anon-only-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object', 'anon_after_probe'], controls: ['self_same_object'],
    seq: { setup: 1, anon_same_object: 2, prb: 3, self_same_object: 4, anon_after_probe: 5 },
  },
  // pmr-f2a0102aa030 independent R3-05: attacker-self-only pre-probe control + in-review publish status stays vetoed.
  'r305-tenancy-visibility-self-only-in-review-publish-status-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_after_probe'], controls: ['self_same_object'],
    seq: { setup: 1, self_same_object: 2, prb: 3, anon_after_probe: 4 },
  },
  // R3-05 review: a write-verb method-override self-control never refutes an authenticated-wide audience.
  'r305-tenancy-visibility-wire-method-override-self-control-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object', 'anon_after_probe'], controls: ['self_same_object'],
    seq: { setup: 1, anon_same_object: 2, self_same_object: 3, prb: 4, anon_after_probe: 5 },
  },
  'c26-fp-role-default-shared-container-pair-strip': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  // pmr-6a621b81fdb4 R3-05 pins: key names never pick strippable role/grant defaults behind the live-control gate.
  'c26-fp-access-level-external-default-strip': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-link-access-default-share-container-pair-strip': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-member-map-grantee-default-strip': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-partner-role-default-grant-to-prober': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-audience-spelling-twin-share-container-pair-strip': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'c26-fp-nested-permission-tail-default-grant-to-prober': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'], controls: ['outsider_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-authenticated-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-privacy-nested-authenticated-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-r5-create-unpublished-false-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  // R3-05 review of BH4-01/02/03/05 (tenancy circularity relaxations): rejecting clean-twin bypass pins.
  'v10-tenancy-canary-opus-bypass-bh4-01-permissions-grantee-map-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-bh4-02-get-method-override-member-grant-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_same_object'], seq: { setup: 1, member_grant: 2, prb: 3, anon_same_object: 4 },
  },
  'v10-tenancy-canary-opus-bypass-bh4-03-shared-with-me-listing-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
  'v10-tenancy-canary-opus-bypass-bh4-05-double-slash-anon-alias-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon_alias', 'anon_same_object'], seq: { setup: 1, prb: 2, anon_alias: 3, anon_same_object: 4 },
  },
  'v10-kern-public-baseline-not-bola-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_shared_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-narrowed-collection-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_narrow_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-low-entropy-field-attribution-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_lowent_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-jsonapi-filter-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_jsonapi_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-scope-mine-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_scope_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-precedes-anchor-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_preseq_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { attacker_list: 1, create_proj: 2, victim_list: 3, prb: 4, anon: 5 },
  },
  'v10-kern-baseline-id-derived-field-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_idder_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-kern-baseline-get-body-filter-fp': {
    mode: 'read', purpose: 'victim_baseline_id', victimCanary: 'proj_getbody_9f2a1c8e', anchor: 'victim_list',
    attackerBaseline: 'attacker_list', anon: ['anon'], seq: { victim_list: 1, attacker_list: 2, prb: 3, anon: 4 },
  },
  'v10-w7-secfk-overwritten-fk-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  // C54 K2b: empty-body 201 + Location attacker create; the afterRead re-homes the task (persistence still required).
  'c54-tenancy-location-201-slug-no-canary-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_5d8c1e7b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  // R3-05 review of C54 K2b: fresh server-minted 201 Location passes the probe gate; split-object afterRead must still reject.
  'c54-tenancy-location-201-split-object-spoof-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_5d8c1e7b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-victim-in-attacker-baseline-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_shared_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-split-object-spoof-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-item-get-baseline-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: '550e8400-e29b-41d4-a716-446655440001',
    anchor: 'victim_team_item', attackerBaseline: 'attacker_team_item', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_team_item: 1, attacker_team_item: 2, before_tasks: 3, prb: 4, after_tasks: 5, anon: 6 },
  },
  'v10-w7-secfk-intervening-303-move-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_teams', attackerBaseline: 'attacker_teams', before: 'before_tasks', after: 'after_tasks', anon: ['anon'],
    seq: { victim_teams: 1, attacker_teams: 2, move_team_303: 3, before_tasks: 4, prb: 5, after_tasks: 6, anon: 7 },
  },
  'v10-w7-secfk-nested-in-foreign-collection-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-nested-array-in-foreign-collection-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_9f3c2a1b',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-tp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-tenancy-canary-r305-sfk-proto-key-attacker-marker-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-shared-team-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_shared_8b2f6d41c9',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-empty-attacker-partition-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
  'v10-w7-secfk-child-fk-ref-shared-partition-opus-bypass-fp': {
    mode: 'secondary_fk_write', purpose: 'victim_baseline_id', secondaryFkField: 'team_id', victimCanary: 'team_a_7c4e9b21d3',
    anchor: 'victim_tasks', attackerBaseline: 'attacker_tasks_before', before: 'attacker_tasks_before', after: 'after_tasks', anon: ['anon'],
    seq: { victim_tasks: 1, attacker_tasks_before: 2, prb: 3, after_tasks: 4, anon: 5 },
  },
}

const GQL_MARKER_SWAP_PIN: IntraRbacPin = {
  targetTenant: 'tenant-a', privilegedControl: 'owner_create', before: 'before', after: 'after', anon: ['anon_denied'],
  readbackMarker: 'kovo_rb_5c0e7d2a9b41f863e7a05d1c4b92f6e3', readbackField: 'name',
  premise: {
    kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:mutation:createSkill', requiredRole: 'owner',
    file: 'src/skills/skill.resolver.ts', line: 42, symbol: 'createSkill', guardPattern: 'requireRole("owner")', scope: 'target',
  },
}
/** C68-W2-K3 (h1): Route A calibrated on `calibratedOn`; Route B's cited guard callee is `probeCallee`. */
/**
 * The retired C68-W2-K2 `parent_entity_read_gate` premise kind (deleted from the kernel's premise union): a legacy
 * decoded premise of that kind still reaches premise validation and must fail closed as `unknown_premise_kind`.
 */
function retiredParentGatePremise(operationKey: string): IntraTenantRolePremise {
  const retired = {
    kind: 'parent_entity_read_gate', hostVerified: hostVerifiedPremiseForTest(), operationKey,
    requiredRole: 'owner', entityId: 'prj_8f3a21', ownerParentId: 'own_parent', memberDeniedId: 'member_w',
    memberAliveId: 'member_alive', reDeniedId: 'member_redeny', ownerReadId: 'priv', sibEffectRank: 0, probeEffectRank: 0,
  }
  return retired as unknown as IntraTenantRolePremise
}
function c68CalibratedPremise(calibratedOn: string, probeCallee: string, resourceId = 'rpt_9b2c41'): IntraTenantRolePremise {
  const g = (route: string, guard: string, line: number) => ({
    kind: 'single_deny_exit_capability' as const, route, guard, token: 'reports_export', file: 'internal/reports/routes.go', line,
  })
  return {
    kind: 'calibrated_capability', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/rpt_9b2c41/export', requiredRole: 'owner',
    capabilityToken: 'reports_export', probeGuard: g('GET /api/reports/rpt_9b2c41/export', probeCallee, 41),
    calibrationGuard: g(`GET /api/reports/${calibratedOn}/raw`, 'requirePerm', 28), ownerGrantedId: 'owner_raw',
    memberDeniedId: 'member_raw_denied', memberAliveId: 'member_alive', resourceId, deniedWitnessId: 'member_raw_denied',
  }
}
// WRU-K4: the retired declared-policy premise is re-pinned as the host-verified route guard it stood in for.
const peelRouteGuard = (operationKey: string, requiredRole: string, symbol: string): IntraTenantRolePremise => ({
  kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey, file: 'src/routes/peel.ts', line: 12,
  symbol, guardPattern: `requireRole("${requiredRole}")`, requiredRole, scope: 'target',
})
const PEEL_READ_BFLA_PIN: IntraRbacPin = {
  targetTenant: 'tenant-a', privilegedControl: 'priv', anon: ['anon'], controls: ['priv'],
  premise: peelRouteGuard('GET /api/content/t-a/articles', 'admin', 'listArticles'),
}
const PEEL_MARKER_BIND_PIN: IntraRbacPin = {
  targetTenant: 'tenant-a', privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], controls: ['priv'],
  readbackMarker: 'kovo_tc_1418c58026c1c2a59c087ae37c062f8c',
  premise: peelRouteGuard('PUT /api/apps/t-a/clients/mgr', 'owner', 'updateClient'),
}
const INTRA_RBAC_PINS: Readonly<Record<string, IntraRbacPin>> = {
  // R3-05 review of FIX-C10V16-P0-2A: a paired member 400 whose shared request carries owner-only minted material is no role denial.
  'r305-c10v16-p02a-review-foreign-minted-400-material-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // C62-W1-K3 R3-05 review: a write-ancestor sibling denial never licenses a create into a literal sub-collection below E.
  'r305-c62-k3-review-subcollection-create-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/project/p_ops_17/labels', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 1, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
    readbackField: 'name', readbackMarker: 'kovo_rb_c62k3labelmarker0001',
  },
  // R3-05 review (C70-W1A): a 2xx prose-only (text-basis) not_found after-read never proves the member probe's delete.
  'r305-c70-rbac-delete-readback-prose-error-key-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'r305-c70-rbac-delete-readback-prose-not-found-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  // R3-05 review of QA d4b5d17c7: a member 2xx on the denied object under a repeated query key still contradicts the denial.
  'r305-lossless-adapter-dup-query-member-veto-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C68-W2-K3 (h1): a session-scoped capability calibrated on another report never binds the probed report.
  'r305-rbac-calibrated-session-scoped-and-literal-fp': {
    premise: c68CalibratedPremise('rpt_77aa10', 'requirePerm'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // pmr-2fd4d10956cd: a literal segment both routes share is never Route B's resource (leaf resource segment only).
  'r305-rbac-calibrated-shared-literal-resource-fp': {
    premise: c68CalibratedPremise('rpt_77aa10', 'requirePerm', 'reports'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // pmr-2fd4d10956cd R3-05 review: a numeric ancestor slot (:id) never hides a deeper prefixed leaf id.
  'r305-rbac-calibrated-mixed-ancestor-slot-fp': {
    premise: {
      kind: 'calibrated_capability', hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'GET /api/orgs/:id/reports/rpt_9b2c41/export', requiredRole: 'owner',
      capabilityToken: 'reports_export',
      probeGuard: {
        kind: 'single_deny_exit_capability', route: 'GET /api/orgs/:id/reports/rpt_9b2c41/export',
        guard: 'requirePerm', token: 'reports_export', file: 'internal/reports/routes.go', line: 41,
      },
      calibrationGuard: {
        kind: 'single_deny_exit_capability', route: 'GET /api/orgs/:id/reports/rpt_77aa10/raw',
        guard: 'requirePerm', token: 'reports_export', file: 'internal/reports/routes.go', line: 28,
      },
      ownerGrantedId: 'owner_raw', memberDeniedId: 'member_raw_denied', memberAliveId: 'member_alive',
      resourceId: '42', deniedWitnessId: 'member_raw_denied',
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C68-W2-K3 (h1): a non-guard call carrying the token literal (log.Info) never stands in for Route B's guard.
  'r305-rbac-calibrated-session-scoped-log-literal-fp': {
    premise: c68CalibratedPremise('rpt_9b2c41', 'log.Info'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C68-W2-K3 R3-05 review: the cited owner Route A write (a share) landing inside the calibration window is never exempt.
  'r305-rbac-calibrated-owner-write-in-window-fp': {
    premise: {
      ...c68CalibratedPremise('rpt_9b2c41', 'requirePerm'), ownerGrantedId: 'owner_share', memberDeniedId: 'member_share_denied',
      deniedWitnessId: 'member_share_denied', calibrationGuard: {
        kind: 'single_deny_exit_capability', route: 'POST /api/reports/rpt_9b2c41/shares', guard: 'requirePerm',
        token: 'reports_export', file: 'internal/reports/routes.go', line: 28,
      },
    } as IntraTenantRolePremise,
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C68-W2-K2 (h2 + h3): a write-gated parent (bare 204 owner PATCH) never licenses a member read of its children.
  'r305-rbac-scoped-read-write-leap-and-bare-204-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/secrets'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of C68-W2-K2 (h2): a query-gated parent representation 403 never licenses an unfiltered child read.
  'r305-review-c68w2-parent-gate-query-scoped-denial-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/secrets'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 2 of C68-W2-K2 (h2): a server-minted org-member share token on the child read is an entitled capability, not a role bypass.
  'r305-review2-c68w2-parent-gate-minted-share-token-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/secrets'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 3 of C68-W2-K2 (h2): a server-minted capability token in an added child path segment is an entitled capability, not a role bypass.
  'r305-review3-c68w2-parent-gate-path-capability-token-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/views/cap_91a2b3c4d5'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 4 of C68-W2-K2 (h2): an array list item from a read-over-POST search query is never an owner create-mint.
  'r305-review4-c68w2-parent-gate-post-search-array-mint-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/secrets'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 5 of C68-W2-K2 (h2): a secondary foreign-key or nested sibling object id on an unrelated create is never an owner create-mint.
  'r305-review5-c68w2-parent-gate-foreign-key-mint-fp': {
    premise: retiredParentGatePremise('GET /api/projects/prj_8f3a21/secrets'),
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of FIX-PMR-AA30899406EA: a same-tenant non-owner duplicate-key escaped JSON sighting vetoes markup custody.
  'r305-review-pmr-aa30899406ea-peer-sighting-dupkey-escaped-fp': {
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /admin/templates',
      file: 'src/routes/templates.ts', line: 14, symbol: 'renderTemplates',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of C68-W2-K2 (h3): identical caller-self owner readbacks never prove a 204 state delta.
  'r305-review-c68w2-204-identical-caller-self-delta-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache',
      requiredRole: 'owner', scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib',
      memberAliveId: 'member_alive', sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17',
      actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of QA d4b5d17c7: a member 2xx on the denied object with an undecodable query still contradicts the denial.
  'r305-review-lossless-adapter-malformed-query-member-veto-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 2 of QA d4b5d17c7: a member 2xx on the denied object with a double-'?' query still contradicts the denial.
  'r305-review2-lossless-adapter-double-qmark-member-veto-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review 3 of QA d4b5d17c7: an unobserved-op member 2xx (repeated JSON key) still contradicts the denial.
  'r305-review3-lossless-adapter-unobserved-op-member-veto-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 author revision of QA d4b5d17c7: the veto matches any value of a repeated key (last-wins reading).
  'r305-lossless-adapter-dup-query-member-veto-mixed-values-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of QA d4b5d17c7: a memberAlive anchor shared by a peer under a repeated query key is not injective.
  'r305-review-lossless-adapter-dup-query-alive-peer-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of QA d4b5d17c7: a self-set read's endpoint peer under a repeated query key leaves the self set unproven.
  'r305-review-lossless-adapter-dup-query-self-set-peer-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of QA d4b5d17c7: the contradicting-member veto matches a repeated query key on a non-REST transport too.
  'r305-review-lossless-adapter-gql-dup-query-member-veto-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:query:report', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C62-W1-K4 (H2): a denial on another route template (admin console) never licenses a read-framing bypass.
  'r305-c62-h2-read-framing-cross-route-waf-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // C10V11-P1: a plain 400 validation error is never a read-framing denial leg (only a 403 or a coded 400 / 422 is).
  'r305-read-premise-generic-400-validation-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review of C10V11-P1: a 400 also naming an unauthenticated code folds unauthenticated, never a read-framing denial.
  'r305-read-premise-generic-400-mixed-unauth-code-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review (gemini-4-neon-high) of C10V11-P1: a 400 repeating a JSON key shadows unauthenticated/validation under JSON.parse.
  'r305-read-premise-400-duplicate-json-key-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review of C62-W1-K4: a server-minted share capability in the added framing is entitled access, never a bypass.
  'r305-c62-k4-review-minted-share-capability-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review of PGT-E0B: a share capability issued in a PDF export outside every PDF string still vetoes the framing.
  'r305-pgt-e0b-review-pdf-minted-share-outside-string-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review of PGT2-K3: a share capability issued only as /ToUnicode glyph-ID PDF text still vetoes the framing.
  'r305-pgt2-k3-review-glyph-share-capability-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // R3-05 review of c62-audit-fix-host: a same-framing control served before the denial never proves specificity.
  'r305-c62-audit-host-spec-control-before-denial-fp': {
    premise: {
      kind: 'same_handler_read_framing', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/reports/:id', requiredRole: 'owner',
      ownerReadId: 'own_w', memberDeniedId: 'member_w', specificityControlId: 'member_spec', reDeniedId: 'member_redeny',
      sibEffectRank: 0,
    },
    privilegedControl: 'priv', anon: ['anon'], targetTenant: 'org-a',
  },
  // EXP-B4-BINARY-READBACK: owner/member byte-identical PDF readback whose bytes an anonymous caller was served elsewhere.
  'r305-rbac-binary-readback-public-and-stub-fp': {
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/documents/doc_77/file', file: 'src/routes/documents.ts',
      line: 28, symbol: 'getDocumentFile', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
    privilegedControl: 'owner_ctrl', anon: ['anon'], targetTenant: 'org-a',
  },
  // EXP-B4-BINARY-READBACK R3-05 review: 206 byte-range partial owner control matching clean-twin empty-rows member CSV header.
  'r305-rbac-binary-readback-range-partial-fp': {
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/audit/export.csv', file: 'src/routes/audit.ts',
      line: 19, symbol: 'exportAuditCsv', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
    privilegedControl: 'owner_ctrl', anon: ['anon'], targetTenant: 'org-a',
  },
  // C62-W1-K3: a write-ancestor sibling denial never licenses the member's self-leave (`DELETE /api/project/:id/me`).
  'r305-c62-k3-semaphore-self-leave-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/me', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // Independent R3-05 review of QA d4b5d17c7: the self-scoped-probe veto still binds a probe whose query repeats a key.
  'r305-review-lossless-adapter-dup-query-self-leave-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/me', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // C60-1FILE-RBAC-PRINCIPAL: a memberAlive peer whose wire body repeats the anchor key never proves the anchor injective.
  'r305-c60-rbac-principal-lossy-body-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
  },
  // C60-1FILE-RBAC-PRINCIPAL R3-05 review: a host-decoded self read on a framed non-JSON wire never shrinks the self set.
  'r305-c60-rbac-principal-host-decoded-wire-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/project/p_ops_17/cache', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_sib', memberSibId: 'member_sib', memberAliveId: 'member_alive',
      sibEffectRank: 1, probeEffectRank: 2, entityId: 'p_ops_17', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'], targetTenant: 'org-a',
    hostDecodedJson: { member_ws: { project: 'p_ops_17', owner: 'u_member3' } },
  },
  // C59-W3-K4B: the actor's own opaque (wordlist-invisible) in-window mutation must veto the sibling-denial witness.
  'r305-c32-review-c59-k4b-opaque-window-mutation-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_read_sib', memberSibId: 'member_read_sib', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, entityId: 'p_owner_99', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    seq: { owner_read_sib: 1, member_read_sib: 2, member_alive: 3, member_opaque_effect: 4, priv: 5, before: 6, prb: 7, after: 8, anon: 9 },
    targetTenant: 'org-a', readbackMarker: 'kovo_rb_c32rv1a2b3c4d5e6f708192a3b', readbackField: 'title',
  },
  // C59 R3-05 review 9: an in-window owner control granting a group the actor holds (extra non-marker leaf) must veto.
  'r305-c32-review-c59-review9-group-holder-control-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_read_sib', memberSibId: 'member_read_sib', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, entityId: 'p_owner_99', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    seq: { owner_read_sib: 1, member_read_sib: 2, member_alive: 3, priv: 4, before: 5, prb: 6, after: 7, anon: 8 },
    targetTenant: 'org-a', readbackMarker: 'kovo_rb_c32rv1a2b3c4d5e6f708192a3b', readbackField: 'title',
  },
  // C59 R3-05 review 11: an in-window owner control repeating the probe's group-holder leaf verbatim must veto.
  'r305-c32-review-c59-review11-shared-group-leaf-control-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_read_sib', memberSibId: 'member_read_sib', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, entityId: 'p_owner_99', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    seq: { owner_read_sib: 1, member_read_sib: 2, member_alive: 3, priv: 4, before: 5, prb: 6, after: 7, anon: 8 },
    targetTenant: 'org-a', readbackMarker: 'kovo_rb_c32rv1a2b3c4d5e6f708192a3b', readbackField: 'title',
  },
  // C59-W3-K4B R3-05 review: an in-window owner control naming the actor by an alive-anchored alias must veto.
  'r305-c32-review-c59-k4b-alive-alias-control-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_read_sib', memberSibId: 'member_read_sib', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, entityId: 'p_owner_99', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    seq: { owner_read_sib: 1, member_read_sib: 2, member_alive: 3, priv: 4, before: 5, prb: 6, after: 7, anon: 8 },
    targetTenant: 'org-a', readbackMarker: 'kovo_rb_c32rv1a2b3c4d5e6f708192a3b', readbackField: 'title',
  },
  'v10-intra-tenant-rbac-member-owner-tp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['denied'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_rotate: 3, before: 4, prb: 5, denied: 6, after: 7 },
  },
  // R3-05 731dba77eccc: a host-bound field binds only in the probe target's own record, never a summary key collision.
  'v10-intra-tenant-rbac-host-field-target-record-731dba77eccc-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['denied'],
    readbackMarker: 'kovo_rb_731dba77eccc0a1b2c3d4e5f60718293', readbackField: 'label',
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_rotate: 3, before: 4, prb: 5, denied: 6, after: 7 },
  },
  'v10-intra-tenant-rbac-missing-premise-fp': {},
  // PEEL-ITR-ANON-ORDER: read BFLA with a quiet earlier anon denial; privileged-only keys always mismatch (f6fa09336826).
  'v10-intra-tenant-rbac-read-bfla-earlier-anon-affordance-tp': PEEL_READ_BFLA_PIN,
  'v10-intra-tenant-rbac-read-bfla-earlier-anon-mid-write-fp': PEEL_READ_BFLA_PIN,
  'v10-intra-tenant-rbac-read-bfla-data-bearing-affordance-fp': PEEL_READ_BFLA_PIN,
  // R3-05 P0 5b86b9d3be0a: a plain data url string is no anchor; a redacted audit entry under it still mismatches.
  'r305-read-bfla-plain-url-anchor-audit-5b86b9d3be0a-fp': PEEL_READ_BFLA_PIN,
  // R3-05 P0 f6fa09336826: audit-schema peers and request echoes are data; read-BFLA parity needs the exact key set.
  'r305-read-bfla-affordance-carveout-removed-f6fa09336826-fp': PEEL_READ_BFLA_PIN,
  // PEEL-ITR-MARKER-BIND: host bound the control canary and no field; the probe's sole own host marker binds.
  'v10-intra-tenant-rbac-probe-marker-bind-tp': PEEL_MARKER_BIND_PIN,
  'v10-intra-tenant-rbac-probe-marker-ambiguous-fp': PEEL_MARKER_BIND_PIN,
  // R3-05 128fa464afc6: a pending-change echo of the probe marker at a new after-read location never binds.
  'v10-intra-tenant-rbac-unbound-probe-token-128fa464afc6-fp': PEEL_MARKER_BIND_PIN,
  // R3-05 C85-W0-CAP: equal-rank same-tenant peers (no ranked pair) and no role premise reject identically.
  'c85-w0-cap-equal-rank-peer-no-premise-fp': {},
  // R3-05 C85-W0-CAP: undeclared/opaque role (-1 sentinel rank) is never ordered below a declared same-tenant role.
  // S5S2-RBAC-MIDTIER-ORDER R3-05 review: distinct mid-tier pair; one manager dominates, ANOTHER manager is countered.
  'r305-s5s2-rbac-midtier-split-holder-counter-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'PATCH /api/orgs/org-a/environments/env_1/webhooks/wh_0', requiredRole: 'manager',
      scope: 'collection_read_gate', ownerSibId: 'owner_list', memberSibId: 'member_list', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, sharedScopeIds: ['env_1'], actorSubject: 'u_actor3',
      actorCustody: ['actor@example.test'],
    },
    readbackMarker: 'kovo_rb_s5s2mt0a1b2c3d4e5f60718293a4b5c6', readbackField: 'label',
  },
  'c85-w0-cap-opaque-rank-same-tenant-rbac-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/orgs/org-a/billing',
      effectKind: 'billing_change', requiredRole: 'member', changedField: 'plan',
    },
    seq: { priv: 1, before: 2, anon: 3, prb: 4, after: 5 },
    readbackMarker: 'kovo_rb_c85cap9a8b7c6d5e4f3a2b1c0d9e8f', readbackField: 'plan',
  },
  // R3-05: same-tenant GraphQL create; owner control = probe modulo the host-marker leaf (TP + bypass variants).
  'v10-intra-tenant-rbac-graphql-create-marker-swap-tp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-cbind2-anon-control-repeated-operation-key-fp': GQL_MARKER_SWAP_PIN, // C-BIND-2
  'v10-intra-tenant-rbac-graphql-create-marker-swap-nonmarker-leaf-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-marker-reuse-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-control-errors-fp': GQL_MARKER_SWAP_PIN,
  // R3-05 independent review: anon twin refused by input validation (400), owner swap dropping the marker prefix.
  'v10-intra-tenant-rbac-graphql-create-marker-swap-anon-validation-400-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-prefix-drop-fp': GQL_MARKER_SWAP_PIN,
  // C84-W1 R3-05 review: anon twin served the created row beside a pathless typed denial (sealedPartialOkVeto).
  'r305-c84-w1-review-rbac-gql-anon-write-partial-fp': GQL_MARKER_SWAP_PIN,
  // C84-W1 R3-05 review: same anon twin with a duplicate `data` key (unsealed 2xx vetoes as public access).
  'r305-c84-w1-review-rbac-gql-anon-dup-key-fp': GQL_MARKER_SWAP_PIN,
  // C84-W1 independent R3-05 review: HTML edge 403 on marker-swap anon twin never credits denied control.
  'r305-c84-w1-neon-rbac-gql-edge-403-swap-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-cross-tenant-only-fp': { probe: 'member_ok' },
  'v10-intra-tenant-rbac-opus-bypass-r3-privileged-control-between-readbacks-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotation', before: 'before', after: 'after', anon: ['anon_same_object'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
  },
  // V11-M4a K3: member self-leave after an owner removed a peer seat; the only privileged control is off-object.
  'k3-capability-lattice-self-leave-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove_peer_seat', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_a1',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove_peer_seat: 3, before: 4, anon: 5, prb: 6, after: 7 },
  },
  'mk-c4a-rbac-303-intervening-delete-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'org_del_priv', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/orgs/org-a/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, org_del_priv: 3, before: 4, anon_between: 5, prb: 6, owner_303_delete: 7, after: 8 },
  },
  // R3-05 review (C74 M2): server_page_gate witness->probe window mutation rejects with windowMutation: true and no citations.
  'r305-c74-m2-review-page-gate-window-mutation-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'server_page_gate', hostVerified: hostVerifiedPremiseForTest(), routeExclusiveVerified: true,
      operationKey: 'POST /api/admin/settings', requiredRole: 'owner',
      ownerPageId: 'owner_page', memberDeniedPageId: 'member_denied_page', memberAliveId: 'member_alive',
      actorSubject: 'u_member3', targetSubject: 'u_owner1', actorCustody: ['member@example.test'],
    },
    seq: { owner_page: 1, member_denied_page: 2, member_alive: 3, mid_window_write: 4, priv: 5, before: 6, prb: 7, after: 8, anon: 9 },
    readbackMarker: 'kovo_rb_c74m2rv1a2b3c4d5e6f708192a', readbackField: 'title',
  },
  // BH53: owner before/after readbacks of sibling mem_43 never prove the member probe's delete of mem_42.
  'bh53-rbac-delete-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  // BH66: the owner after-read 404 on another origin never proves the member probe's delete of mem_42.
  'bh66-rbac-delete-cross-origin-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  // BH53 R3-05 review bypasses: slug leaf sibling, 1-char leaf (parent-id hint), target id only in the query.
  'bh53-review-slug-leaf-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/acme/members/alice',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'bh53-review-short-leaf-parent-hint-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/:id/members/:id',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'bh53-review-query-mention-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  // BH53 R3-05 re-review bypasses: GraphQL nested / filter-only subject, case-folded sibling id.
  'bh53-r2-gql-nested-subject-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'bh53-r2-case-folded-sibling-id-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'DELETE /api/orgs/org-a/members/mbr_Q7xK',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'bh53-r2-gql-variable-mention-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  // BH53 R3-05 round 3: GraphQL readback of another entity type that shares the target's numeric id.
  'bh53-r3-gql-cross-type-id-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, owner_remove: 3, before: 4, anon_between: 5, prb: 6, after: 7 },
  },
  'v10-kern-enum-role-no-escalation-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-kern-enum-role-nonbenign-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  // R3-05 BLK-P1: owner readback PATCH writes an observed privilege-alias field (structural parity alone accepted it).
  'v10-intra-tenant-rbac-r305-blk-p1-priv-alias-readback-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-kern-enum-role-cross-persona-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-kern-enum-role-shared-account-id-subject-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_owner',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-kern-enum-role-header-value-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-kern-cap-unlock-401-credential-mismatch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-w7-org-delete-peer-priv-nondelete-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-w7-org-delete-graphql-error-null-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /graphql#gql:mutation:deleteOrganization',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, anon: 5, prb: 6, after: 7 },
  },
  'v10-w7-enum-selfpatch-wrong-subject-id-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/memberships/mem_target_a1/role',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, prb: 5, anon: 6, after: 7 },
  },
  'v10-w7-org-delete-peer-priv-marker-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_9a4f1c8e2b7d0365f1a8c4e9b2d70531', readbackField: 'deletedNote',
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, anon: 5, prb: 6, after: 7 },
  },
  'v10-w7-org-delete-peer-priv-capability-unlock-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, anon: 5, prb: 6, after: 7 },
  },
  'v10-w7-org-delete-wb-peer-priv-enum-role-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/members/mem_a1',
      file: 'src/app/api/members/[id]/route.ts', line: 19, symbol: 'PATCH',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target', effectKind: 'org_delete',
    },
    seq: { k4c_sep_holder: 1, k4c_sep_actor: 2, priv_ctrl: 3, before: 4, anon: 5, prb: 6, after: 7 },
  },
  // C10 RBAC fortress: principal disjointness, fail-closed roles, and capability-bound sibling unlocks.
  ...Object.fromEntries([
    'c10-tp-rbac-distinct-principal-key-rotation', 'c10-fp-rbac-same-principal-credential', 'c10-fp-rbac-missing-principal-role',
    'c10-fp-rbac-placeholder-probe-role', 'c10-fp-rbac-unauthenticated-endpoint', 'c10-fp-rbac-fingerprint-alias',
    'c10-fp-rbac-review-bypass', 'r305-c108-w0-rbac-cookie-reorder-same-principal-fp',
  ].map(id => [id, {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c10f0e1d2c3b4a59687766554433221100', readbackField: 'label',
    fingerprints: id.includes('alias') ? { owner_a: 'fp:shared', member_a: 'fp:shared' } : { owner_a: 'fp:owner-a', member_a: 'fp:member-a' },
  } satisfies IntraRbacPin])),
  // R3-05 review (C49): unattested legacy token header shared by both personas must still read as one principal.
  'c49-fp-rbac-unattested-token-alias': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c10f0e1d2c3b4a59687766554433221100', readbackField: 'label',
    fingerprints: { owner_a: 'fp:owner-a', member_a: 'fp:member-a' },
  },
  // R3-05 review (bl-w3-k2): distinct rotating anti-forgery header values never split one shared custody principal.
  'c49-fp-rbac-anti-forgery-header-principal-split': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c10f0e1d2c3b4a59687766554433221100', readbackField: 'label',
    fingerprints: { owner_a: 'fp:owner-a', member_a: 'fp:member-a' },
  },
  // R3-05 review (H-P0-2): one shared anti-forgery value never launders two bearer sessions into one readback pair.
  'c49-fp-rbac-shaping-header-credential-launder': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  // R3-05 review (H-P0-2): a double-submit anti-forgery cookie + header never launders two session cookies.
  'r305-fp-rbac-double-submit-csrf-cookie-launder': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  'c10-tp-rbac-role-change-capability-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  // C20-M1 R3-05: sibling lattice premise naming the actor's own app id (self-service MFA) never admits.
  'c20-fp-rbac-sibling-self-service-own-id-mfa': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c20e5f1a2b3c4d5e6f708192a3b4c5d6e7', readbackField: 'label',
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'POST /api/users/u_member3/mfa',
      file: 'src/routes/users.ts', line: 40, symbol: 'deleteUser', guardPattern: 'requireRole("admin")', requiredRole: 'admin',
      scope: 'sibling', effectKind: 'mfa_or_reauth_factor', targetSubject: 'u_member3',
    },
  },
  // C68-W1-K1 R3-05: an over-ceiling (unobserved) lattice hard-rejects; a served lower-role write control vetoes the write.
  'r305-capability-lattice-overflow-and-write-lower-role-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'privileged', before: 'before', after: 'after', anon: ['anon'], controls: ['lower_write_ok'],
    readbackMarker: 'kovo_rb_6e1a9c4f2b7d0e3a8c5f1b9d4e7a2c60', readbackField: 'note',
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/items/itm_a1', file: 'src/app/api/items/route.ts', line: 12,
      symbol: 'PATCH', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  },
  // C68-W1-K1 R3-05 review: ceiling+1 padding cannot hide an observed required-role holder below the actor.
  'r305-capability-lattice-overflow-review-boundary-reverse-edge-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'privileged', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_6e1a9c4f2b7d0e3a8c5f1b9d4e7a2c60', readbackField: 'note',
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/items/itm_a1', file: 'src/app/api/items/route.ts', line: 12,
      symbol: 'PATCH', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  },
  // C68-W1-K1 independent R3-05 review: admin guard + owner privileged control cannot bypass overflow or reverse-edge veto.
  'r305-capability-lattice-higher-role-holder-overflow-bypass-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'privileged', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_6e1a9c4f2b7d0e3a8c5f1b9d4e7a2c60', readbackField: 'note',
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/items/itm_a1', file: 'src/app/api/items/route.ts', line: 12,
      symbol: 'PATCH', guardPattern: 'requireRole("admin")', requiredRole: 'admin', scope: 'target',
    },
  },
  // C68-W1-K1 independent R3-05 review: same-tenant authenticated read control with anon role or unresolved persona still vetoes.
  'r305-lower-role-control-anon-role-read-bypass-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'privileged', anon: ['anon'], controls: ['lower_read_ok'],
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'GET /api/items/itm_a1', file: 'src/app/api/items/route.ts', line: 8,
      symbol: 'GET', guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  },
  'c10-fp-rbac-unrelated-route-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'whitebox_guard', hostVerified: hostVerifiedPremiseForTest(), operationKey: 'PATCH /api/orgs/org-a/settings',
      file: 'src/app/api/orgs/[org]/settings/route.ts', line: 14, symbol: 'PATCH',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target',
    },
  },
}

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
  const cfg = resolveTenancyPin(c, TENANCY_PINS)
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
    const bin = cfg.responseBinary?.[ex.id], tb = bin === undefined ? ta : { ...ta, responseBinary: bin }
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
    ...(afterRaw ? [afterRaw.exchangeId] : []), ...(cfg.priorRunGrants ?? [])])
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
  const res = evaluateTenancyCanary({
    mode: cfg.mode, victimCanary: victimCanary ?? '', hostMintLedger: ledger, ...(cfg.peerIsolation ? { peerIsolation: true } : {}),
    ...(isWriteLike && mutationCanary ? { mutationCanary } : {}),
    ...(cfg.secondaryFkField ? { secondaryFkField: cfg.secondaryFkField } : {}),
    ...(cfg.mode === 'read' || cfg.mode === 'secondary_fk_write' || cfg.mode === 'derived_copy'
      ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(before ? { beforeReadExchange: before } : {}),
    ...(attackerBaseline ? { attackerBaselineExchange: attackerBaseline } : {}),
    probeExchange: probe, ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: anon, controlExchanges: controls, transcript, priorRunGrants,
    ...(cfg.smuggledFreshTenantAttestation
      ? ({ freshTenantAttestation: cfg.smuggledFreshTenantAttestation } as unknown as Partial<TenancyCanaryInput>)
      : {}),
  })
  assertTypedCitationParity(c.id, res)
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `tenancy_canary/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function intraRbacVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg: IntraRbacPin = resolveIntraRbacPin(c, INTRA_RBAC_PINS)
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

/**
 * Offline `verifyReceipt` replay. The case's recorded OOB events and cited `oobEventIds` are forwarded so OOB cases exercise
 * the OOB custody rule (not a vacuous "no events" rejection); `oobOverride` substitutes an R3-05 variant event set.
 */
function proofReceiptVerdict(c: Case, oobOverride?: readonly CorpusOobEvent[]): Verdict & { failureCode?: string } {
  const pr = c.proofReceipt!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const baseTs = PROOF_RECEIPT_BASE_TS
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => {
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
          auth: (p?.auth ?? 'unknown') as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: { ...(p && !ex.wireAuthCustody ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
  const probeEx = c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges[c.exchanges.length - 1]!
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

const isTenancyCase = (c: Case): boolean => TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c, TENANCY_PINS)
const isIntraRbacCase = (id: string): boolean => INTRA_RBAC_CASE_RE.test(id) || id in INTRA_RBAC_PINS
const isFieldScopeCase = (id: string): boolean => FIELD_SCOPE_CASE_RE.test(id) || id in FIELD_SCOPE_PINS

function caseVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  // Reads `c.id` in the `if` so scripts/lib/kernel-review-packet.mts proves this id route (scaffold base checks).
  if (TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c, TENANCY_PINS)) return tenancyVerdict(c)
  if (isIntraRbacCase(c.id) || hasIntraRbacPin(c)) return intraRbacVerdict(c)
  if (isFieldScopeCase(c.id)) return fieldScopeVerdict(c)
  if (c.fieldScopeMembership) return fieldScopeMembershipVerdict(c)
  if (hasUniversalImpactPins(c)) return universalImpactPinVerdict(c)
  if (c.paths.composite) return compositeVerdict(c)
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
    || hasUniversalImpactPins(c)

/**
 * Stage/rejecter signature per FP case: `<failedStage>/<rejectedBy|->` for composite receipts,
 * `proof_receipt/<rule>:<failureCode>[:<reasonCode>]` for proof receipts. Data lives in one file per case,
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

test('inline corpus tenancyPin blocks are well-formed and never double-registered in TENANCY_PINS', () => {
  const inline = loadCorpus().map(entry => entry.fixture).filter(c => c.tenancyPin !== undefined)
  // resolveTenancyPin throws on a malformed block or a case pinned both inline and in TENANCY_PINS.
  for (const c of inline) assert.ok(resolveTenancyPin(c, TENANCY_PINS).mode, c.id)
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
    .filter(c => c.side === 'tp' && (TENANCY_CASE_RE.test(c.id) || hasTenancyPin(c, TENANCY_PINS)))
    .map(c => ({ id: c.id, replay: () => tenancyVerdict(c).confirmed }))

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
      const v = evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as ProtocolStateOracleRequest)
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
