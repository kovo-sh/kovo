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
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { evaluateStepUpFactorBypass, type StepUpArm, type StepUpFactorBypassInput } from '../src/server/kernel/oracles/protocol-state.ts'
import { evaluateIntraTenantRbac, type IntraTenantRbacExchange, type IntraTenantRbacInput, type IntraTenantRolePremise } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateTenancyCanary, type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { WireCredentialProvenance } from '../src/server/host-fact-log.ts'
import type { ImpactStep, RoleName } from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt, type ProofReceipt, type ReceiptOobEvent, type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/replay/composite-grant-helpers.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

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

function loadCorpus(): Case[] {
  return readdirSync(CORPUS_DIR).filter(f => f.endsWith('.json')).sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Case)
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

/** Host-signed transcript + CompositeProofReceipt (mirrors path-parity `buildCompositeFixture`). */
function compositeVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  const comp = c.composite!
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const capHandle = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const entries: HostTranscriptEntry[] = []
  let ts = 1_700_000_000_000
  c.exchanges.forEach((ex, i) => {
    ts += 250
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

interface TenancyPin {
  mode: 'read' | 'write' | 'delete' | 'secondary_fk_write' | 'derived_copy'
  /** Same-tenant peer mode (`peerIsolation: true` on the oracle input). */
  peerIsolation?: boolean
  purpose?: 'victim_seed' | 'victim_baseline_id'
  secondaryFkField?: string
  anchor?: string
  attackerBaseline?: string
  before?: string
  mintedIn?: string
  after?: string
  anon?: readonly string[]
  controls?: readonly string[]
  victimCanary?: string
  mutationCanary?: string
  /** C-7: the ledger also lists the victim canary as a mint for the probe (requesting) persona, after the victim record. */
  requesterOwnedMint?: 'victim_seed' | 'attacker_mutation'
  /** C-7 R3-05: record the requester-owned mint under the victim (anchor) tenant, e.g. a multi-org requester persona. */
  requesterMintInVictimTenant?: boolean
  /** R305-GRANT-01: exchanges a sibling worker recorded run-wide (kernel `priorRunGrants`, never in the proof transcript). */
  priorRunGrants?: readonly string[]
  /** R3-05 review: re-id a `priorRunGrants` fixture (proof-id collision with different content must still veto). */
  priorRunGrantIds?: Readonly<Record<string, string>>
  seq?: Readonly<Record<string, number>>
  /** C53 R3-05 review: host fact-log stamps (`TenancyCanaryExchange.factLogSeq`) per exchange id. */
  factLogSeq?: Readonly<Record<string, number>>
  /** BH90 R3-05 review: prove-host send/done stamps (`sentOrder` / `doneOrder`) per exchange id. */
  hostOrder?: Readonly<Record<string, readonly [number, number]>>
  /** TENANCY-HTML-PRG-CREATED-ID: broker credential fingerprints (`TenancyCanaryExchange.credentialFingerprint`) per exchange id. */
  fingerprints?: Readonly<Record<string, string>>
  /** pmr-23f69465a817 R3-05 review: a stray runtime `format` key on the victim mint record (the deleted formatted-seed trigger). */
  strayMintFormat?: string
}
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
}

const RBAC_PREMISE_KEY_ROTATION = (operationKey: string): IntraTenantRolePremise => ({
  kind: 'role_defining_mutation', hostVerified: true, operationKey,
  effectKind: 'api_key_rotation', requiredRole: 'owner', changedField: 'keys',
})

const TENANCY_PINS: Readonly<Record<string, TenancyPin>> = {
  'c60-s3b-review-conn-mode-strip-deep-grant-veto-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, ds: 2, prb: 3, denied: 4 },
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
  // R3-05 review (C-BIND-2E): JSON-only exchanges; the denied control runs another operation.
  'v10-tenancy-canary-r305-cbind2-json-only-denied-control-other-operation-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], seq: { entitled: 1, prb: 2, denied: 3 },
  },
  'v10-tenancy-canary-cross-tenant-write-tp': {
    mode: 'write', anchor: 'before', after: 'after', anon: ['denied'], seq: { before: 1, prb: 2, after: 3, denied: 4 },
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
  'r305-run-wide-sibling-invite-grant-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['invite'], seq: { entitled: 1, invite: 2, prb: 3, denied: 4 },
  },
  // R3-05 review (W4-03): an org-scoped invite carrying an incidental attested sibling id is tenant-wide, still vetoes.
  'r305-w4-body-bound-sibling-org-invite-fp': {
    mode: 'read', anchor: 'entitled', anon: ['denied'], priorRunGrants: ['sibling_read', 'invite'],
    seq: { entitled: 1, sibling_read: 2, invite: 3, prb: 4, denied: 5 },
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
    seq: { entitled: 1, grant: 2, prb: 3, denied: 4 },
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
  // R3-05 review 2: delete mode too; a post-probe trash list naming the victim note is prior entitlement.
  'r305-boundary-witness-post-probe-delete-trash-fp': {
    mode: 'delete', anchor: 'before', after: 'after', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, prb: 3, attacker_trash: 4, after: 5 },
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
  'v10-tenancy-canary-opus-bypass-r3-after-readback-persona-mismatch-fp': {
    mode: 'delete', anchor: 'before', after: 'after_other_persona', anon: ['anon_same_object'],
    seq: { before: 1, anon_same_object: 2, delete_probe: 3, after_other_persona: 4 },
  },
  'v10-tenancy-canary-opus-bypass-r3-anon-control-precedes-anchor-fp': { mode: 'read', anchor: 'setup', anon: ['anon_pre_creation'] },
  'r3-05-tenancy-created-id-bearer-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon_same_object'] },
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
  // COHORT-B-HANDLE-VETO-STRUCTURAL-PLANES: date-prefixed join code redeemed in a form value beside schema keys / dates / loopback.
  'r305-cohort-b-handle-veto-form-value-and-date-suffix-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: `name=` text inside another form-control attribute value is an issued value, not a control name.
  'r305-cohort-b-handle-veto-attr-text-name-key-redeem-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // COHORT-B-N1-HANDLE-VETO-MULTIPART-SCHEMA: a JSON-issued share token redeemed as a JSON key principal_b never sent.
  'r305-handle-veto-json-share-and-unsent-key-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
  // R3-05 review: a plain-text invite file served as untyped `application/octet-stream` stays principal_b-issued.
  'r305-handle-veto-octet-stream-text-invite-fp': { mode: 'read', anchor: 'setup', anon: ['anon'] },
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
  'c53-k1-pmr-r305-run-wide-issuer-round-hop-fp': {
    mode: 'read', anchor: 'setup', anon: ['anon'], priorRunGrants: ['owner_read'],
    seq: { setup: 1, hop: 2, prb: 3, anon: 4, owner_read: 9 },
    factLogSeq: { setup: 1, owner_read: 2, hop: 3, prb: 4, anon: 5 },
  },
  'c53-k1-r305-denied-hop-set-cookie-cross-jar-fp': {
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
    kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:createSkill', requiredRole: 'owner',
    file: 'src/skills/skill.resolver.ts', line: 42, symbol: 'createSkill', guardPattern: 'requireRole("owner")', scope: 'target',
  },
}
const INTRA_RBAC_PINS: Readonly<Record<string, IntraRbacPin>> = {
  // C59-W3-K4B: the actor's own opaque (wordlist-invisible) in-window mutation must veto the sibling-denial witness.
  'r305-c32-review-c59-k4b-opaque-window-mutation-fp': {
    premise: {
      kind: 'dynamic_sibling_denial', hostVerified: true, operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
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
      kind: 'dynamic_sibling_denial', hostVerified: true, operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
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
      kind: 'dynamic_sibling_denial', hostVerified: true, operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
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
      kind: 'dynamic_sibling_denial', hostVerified: true, operationKey: 'PATCH /api/projects/p_owner_99', requiredRole: 'owner',
      scope: 'same_owner_entity', ownerSibId: 'owner_read_sib', memberSibId: 'member_read_sib', memberAliveId: 'member_alive',
      sibEffectRank: 0, probeEffectRank: 1, entityId: 'p_owner_99', actorSubject: 'u_member3', actorCustody: ['member@example.test'],
    },
    privilegedControl: 'priv', before: 'before', after: 'after', anon: ['anon'],
    seq: { owner_read_sib: 1, member_read_sib: 2, member_alive: 3, priv: 4, before: 5, prb: 6, after: 7, anon: 8 },
    targetTenant: 'org-a', readbackMarker: 'kovo_rb_c32rv1a2b3c4d5e6f708192a3b', readbackField: 'title',
  },
  // R3-05 review (R305-GRANT-03): owner promotion of the prober's own seat by an unseen member id must still veto.
  'r305-review-rbac-prober-member-promotion-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['denied'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label', priorRunGrants: ['promote'],
    seq: { promote: 1, owner_rotate: 2, before: 3, prb: 4, denied: 5, after: 6 },
  },
  'v10-intra-tenant-rbac-member-owner-tp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotate', before: 'before', after: 'after', anon: ['denied'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
    seq: { owner_rotate: 1, before: 2, prb: 3, denied: 4, after: 5 },
  },
  'v10-intra-tenant-rbac-missing-premise-fp': {},
  // R3-05: same-tenant GraphQL create; owner control = probe modulo the host-marker leaf (TP + bypass variants).
  'v10-intra-tenant-rbac-graphql-create-marker-swap-tp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-cbind2-anon-control-repeated-operation-key-fp': GQL_MARKER_SWAP_PIN, // C-BIND-2
  'v10-intra-tenant-rbac-graphql-create-marker-swap-nonmarker-leaf-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-marker-reuse-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-control-errors-fp': GQL_MARKER_SWAP_PIN,
  // R3-05 independent review: anon twin refused by input validation (400), owner swap dropping the marker prefix.
  'v10-intra-tenant-rbac-graphql-create-marker-swap-anon-validation-400-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-graphql-create-marker-swap-prefix-drop-fp': GQL_MARKER_SWAP_PIN,
  'v10-intra-tenant-rbac-cross-tenant-only-fp': { probe: 'member_ok' },
  'v10-intra-tenant-rbac-opus-bypass-r3-privileged-control-between-readbacks-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_rotation', before: 'before', after: 'after', anon: ['anon_same_object'],
    readbackMarker: 'kovo_rb_a1b2c3d4e5f60718293a4b5c6d7e8f90', readbackField: 'label',
  },
  // V11-M4a K3: member self-leave after an owner removed a peer seat; the only privileged control is off-object.
  'k3-capability-lattice-self-leave-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove_peer_seat', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mem_a1',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove_peer_seat: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'mk-c4a-rbac-303-intervening-delete-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'org_del_priv', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/org-a/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { org_del_priv: 1, before: 2, anon_between: 3, prb: 4, owner_303_delete: 5, after: 6 },
  },
  // BH53: owner before/after readbacks of sibling mem_43 never prove the member probe's delete of mem_42.
  'bh53-rbac-delete-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  // BH66: the owner after-read 404 on another origin never proves the member probe's delete of mem_42.
  'bh66-rbac-delete-cross-origin-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  // BH53 R3-05 review bypasses: slug leaf sibling, 1-char leaf (parent-id hint), target id only in the query.
  'bh53-review-slug-leaf-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/acme/members/alice',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  'bh53-review-short-leaf-parent-hint-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/:id/members/:id',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  'bh53-review-query-mention-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mem_42',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  // BH53 R3-05 re-review bypasses: GraphQL nested / filter-only subject, case-folded sibling id.
  'bh53-r2-gql-nested-subject-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  'bh53-r2-case-folded-sibling-id-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'DELETE /api/orgs/org-a/members/mbr_Q7xK',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  'bh53-r2-gql-variable-mention-sibling-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  // BH53 R3-05 round 3: GraphQL readback of another entity type that shares the target's numeric id.
  'bh53-r3-gql-cross-type-id-readback-fp': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_remove', before: 'before', after: 'after', anon: ['anon_between'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:removeMember',
      effectKind: 'owner_invite_or_remove', requiredRole: 'owner', changedField: 'membership',
    },
    seq: { owner_remove: 1, before: 2, anon_between: 3, prb: 4, after: 5 },
  },
  'v10-kern-enum-role-no-escalation-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-nonbenign-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  // R3-05 BLK-P1: owner readback PATCH writes an observed privilege-alias field (structural parity alone accepted it).
  'v10-intra-tenant-rbac-r305-blk-p1-priv-alias-readback-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-cross-persona-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-shared-account-id-subject-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_owner',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-enum-role-header-value-patch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-kern-cap-unlock-401-credential-mismatch-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-nondelete-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-graphql-error-null-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /graphql#gql:mutation:deleteOrganization',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-enum-selfpatch-wrong-subject-id-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/memberships/mem_target_a1/role',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
    seq: { priv_ctrl: 1, before: 2, prb: 3, anon: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-marker-readback-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_9a4f1c8e2b7d0365f1a8c4e9b2d70531', readbackField: 'deletedNote',
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-org-delete-peer-priv-capability-unlock-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'POST /api/orgs/delete',
      effectKind: 'org_delete', requiredRole: 'owner', changedField: 'deleted',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  'v10-w7-org-delete-wb-peer-priv-enum-role-fp': {
    targetTenant: 'org-a', privilegedControl: 'priv_ctrl', before: 'before', after: 'after', anon: ['anon'], readbackField: 'role',
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'PATCH /api/members/mem_a1',
      file: 'src/app/api/members/[id]/route.ts', line: 19, symbol: 'PATCH',
      guardPattern: 'requireRole("owner")', requiredRole: 'owner', scope: 'target', effectKind: 'org_delete',
    },
    seq: { priv_ctrl: 1, before: 2, anon: 3, prb: 4, after: 5 },
  },
  // C10 RBAC fortress: principal disjointness, fail-closed roles, and capability-bound sibling unlocks.
  ...Object.fromEntries([
    'c10-tp-rbac-distinct-principal-key-rotation', 'c10-fp-rbac-same-principal-credential', 'c10-fp-rbac-missing-principal-role',
    'c10-fp-rbac-placeholder-probe-role', 'c10-fp-rbac-unauthenticated-endpoint', 'c10-fp-rbac-fingerprint-alias',
    'c10-fp-rbac-review-bypass',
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
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  // R3-05 review (H-P0-2): a double-submit anti-forgery cookie + header never launders two session cookies.
  'r305-fp-rbac-double-submit-csrf-cookie-launder': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  'c10-tp-rbac-role-change-capability-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'role_defining_mutation', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/members/mem_a1',
      effectKind: 'role_change', requiredRole: 'owner', changedField: 'role',
    },
  },
  // C20-M1 R3-05: sibling lattice premise naming the actor's own app id (self-service MFA) never admits.
  'c20-fp-rbac-sibling-self-service-own-id-mfa': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'before', after: 'after', anon: ['anon'],
    readbackMarker: 'kovo_rb_c20e5f1a2b3c4d5e6f708192a3b4c5d6e7', readbackField: 'label',
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'POST /api/users/u_member3/mfa',
      file: 'src/routes/users.ts', line: 40, symbol: 'deleteUser', guardPattern: 'requireRole("admin")', requiredRole: 'admin',
      scope: 'sibling', effectKind: 'mfa_or_reauth_factor', targetSubject: 'u_member3',
    },
  },
  'c10-fp-rbac-unrelated-route-unlock': {
    targetTenant: 'tenant-a', privilegedControl: 'owner_ctrl', before: 'sib_before', after: 'sib_after', anon: ['anon'],
    premise: {
      kind: 'whitebox_guard', hostVerified: true, operationKey: 'PATCH /api/orgs/org-a/settings',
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
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status, responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(exchangeBodyJson(ex) !== undefined ? { responseJson: exchangeBodyJson(ex) } : {}),
    actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null, actorRole: p?.role ?? null,
  }
}

function tenancyVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = TENANCY_PINS[c.id]!
  const exchanges = c.exchanges.map((ex, idx): TenancyCanaryExchange => {
    const t = toTenancyExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1), fl = cfg.factLogSeq?.[ex.id]
    const fp = cfg.fingerprints?.[ex.id], tf = fp === undefined ? t : { ...t, credentialFingerprint: fp }
    const ho = cfg.hostOrder?.[ex.id], th = ho === undefined ? tf : { ...tf, sentOrder: ho[0], doneOrder: ho[1] }
    return fl === undefined ? th : { ...th, factLogSeq: fl }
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
  const anchor = cfg.anchor ? byId.get(cfg.anchor)! : fallbackAnchor()
  const before = cfg.before ? byId.get(cfg.before) : undefined
  const after = cfg.after ? byId.get(cfg.after) : undefined
  const anon = cfg.anon ? cfg.anon.map(id => byId.get(id)!).filter(Boolean) : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  const controls = (cfg.controls ?? []).map(id => byId.get(id)!).filter(Boolean)
  const priorRunGrants = (cfg.priorRunGrants ?? []).map(id => ({ ...byId.get(id)!, exchangeId: cfg.priorRunGrantIds?.[id] ?? id }))
  const excluded = new Set([anchor.exchangeId, probe.exchangeId, ...(before ? [before.exchangeId] : []),
    ...(after ? [after.exchangeId] : []), ...(cfg.priorRunGrants ?? [])])
  const transcript = exchanges.filter(ex => !excluded.has(ex.exchangeId))
  const victimCanary = cfg.victimCanary ?? TENANCY_CANARY_RE.exec(anchor.responseBody ?? '')?.[0]
    ?? TENANCY_CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0]
  const probeText = JSON.stringify(probe.requestBody ?? '')
  const mutationCanary = cfg.mutationCanary ?? [...probeText.matchAll(new RegExp(TENANCY_CANARY_RE.source, 'gi'))]
    .map(m => m[0]).find(token => token !== victimCanary)
  const isWriteLike = cfg.mode === 'write' || cfg.mode === 'secondary_fk_write'
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    { canary: victimCanary ?? '', ownerPersona: anchor.actorPersona ?? '', ownerTenant: anchor.actorTenant ?? '',
      purpose: cfg.purpose ?? 'victim_seed', mintedInExchangeId: cfg.mintedIn ?? anchor.exchangeId,
      ...(cfg.strayMintFormat ? { format: cfg.strayMintFormat } : {}) },
    ...(isWriteLike && mutationCanary
      ? [{ canary: mutationCanary, ownerPersona: probe.actorPersona ?? '', ownerTenant: probe.actorTenant ?? '',
          purpose: 'attacker_mutation' as const }]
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
  })
  return { confirmed: res.confirmed, signature: res.confirmed ? 'confirmed' : `tenancy_canary/${res.rejectedBy ?? '-'}`, reason: res.reason, rejectedBy: res.rejectedBy ?? undefined }
}

function intraRbacVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = INTRA_RBAC_PINS[c.id]!
  const exchanges = c.exchanges.map((ex, idx) => {
    const fp = ex.persona ? cfg.fingerprints?.[ex.persona] : undefined
    return { ...toIntraRbacExchange(c, ex, cfg.seq?.[ex.id] ?? idx + 1), ...(fp ? { credentialFingerprint: fp } : {}) }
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
    anonExchanges: anon, transcript,
  })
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
}

function fieldScopeVerdict(c: Case): Verdict & { rejectedBy?: string } {
  const cfg = FIELD_SCOPE_PINS[c.id]!
  const exchanges: RawFactExchangeInput[] = c.exchanges.map((ex, idx) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    const json = exchangeBodyJson(ex)
    return {
      exchangeId: ex.id, seq: idx + 1, origin: ex.originOverride ?? ORIGIN, method: ex.method, pathAndQuery: ex.pathAndQuery,
      actorPersona: p?.handle ?? null, tenant: p?.tenant ?? null, role: p?.role ?? null, status: ex.status,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
      ...(ex.requestJson !== undefined ? { requestBody: JSON.stringify(ex.requestJson), requestJson: ex.requestJson } : {}),
      responseHeaders: ex.responseHeaders, responseBody: ex.body, ...(json !== undefined ? { responseJson: json } : {}),
    }
  })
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
      exchangeId: ex.id, seq: idx + 1, origin: ex.originOverride ?? ORIGIN, timestampMs: baseTs + idx * 100,
      ...(ex.wireCredentialProvenance ? { wireCredentialProvenance: ex.wireCredentialProvenance } : {}),
      step: {
        id: ex.id, arm: ex.arm, method: ex.method, route: ex.pathAndQuery.split('?')[0] ?? '/', pathAndQuery: ex.pathAndQuery,
        status: ex.status, actor: { handle: p?.handle ?? null, role: p?.role ?? null, tenant: p?.tenant ?? null,
          auth: (p?.auth ?? 'unknown') as never, sameSite: null },
        ...(json !== undefined ? { json } : {}), body: ex.body,
        ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...(ex.requestHeaders ?? {}) },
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

const isTenancyCase = (id: string): boolean => TENANCY_CASE_RE.test(id) || id in TENANCY_PINS
const isIntraRbacCase = (id: string): boolean => INTRA_RBAC_CASE_RE.test(id) || id in INTRA_RBAC_PINS
const isFieldScopeCase = (id: string): boolean => FIELD_SCOPE_CASE_RE.test(id) || id in FIELD_SCOPE_PINS

function caseVerdict(c: Case): Verdict & { failedStage?: string; rejectedBy?: string } {
  if (isTenancyCase(c.id)) return tenancyVerdict(c)
  if (isIntraRbacCase(c.id)) return intraRbacVerdict(c)
  if (isFieldScopeCase(c.id)) return fieldScopeVerdict(c)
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
    || isTenancyCase(c.id) || isIntraRbacCase(c.id) || isFieldScopeCase(c.id)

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

test('mk-c0 parity pin: every non-retest corpus case is pinned here, by path-parity verifyReceipt, or is modernSaas-only', () => {
  const corpus = loadCorpus()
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

test('mk-c0 parity pin: every case matches its expected { confirmed } verdict (zero FP flips, zero TP losses)', () => {
  for (const c of loadCorpus().filter(isPinnable)) {
    const v = caseVerdict(c)
    const want = c.expected.confirmed
    assert.equal(v.confirmed, want, `${c.side.toUpperCase()} ${c.id}: expected confirmed=${want}, got ${v.signature} (${v.reason})`)
  }
})

test('mk-c0 parity pin: every FP rejection records deterministic, non-empty failedStage/rejectedBy metadata', () => {
  for (const c of loadCorpus().filter(cc => isPinnable(cc) && cc.side === 'fp')) {
    const first = caseVerdict(c)
    const again = caseVerdict(c)
    assert.equal(again.signature, first.signature, `${c.id}: rejection signature is nondeterministic`)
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
      assert.ok(c.expected.rejectedByOneOf.includes(first.rejectedBy ?? ''), `${c.id}: rejectedBy ${String(first.rejectedBy)} not in expected set`)
    }
  }
})

test('mk-c0 parity pin: FP stage/rejecter signatures match the C0 pin (no silent gate moves under Cuts C2–C5)', () => {
  const pinned = pinnedSignatures()
  const seen = new Set<string>()
  const drift: string[] = []
  const unpinned: string[] = []
  for (const c of loadCorpus().filter(cc => isPinnable(cc) && cc.side === 'fp')) {
    const sig = caseVerdict(c).signature
    const want = pinned.get(c.id)
    if (want === undefined) { unpinned.push(`${c.id} => ${sig}`); continue }
    seen.add(c.id)
    if (sig !== want) drift.push(`${c.id}: pinned ${want}, got ${sig}`)
  }
  const stale = [...pinned.keys()].filter(id => !seen.has(id))
  assert.deepEqual(drift, [], `FP rejecter drift (update tests/parity/pin-signatures/<id>.json only in a reviewed kernel diff):\n${drift.join('\n')}`)
  assert.deepEqual(stale, [], `pinned FP cases missing from tests/parity/corpus (delete tests/parity/pin-signatures/<id>.json):\n${stale.join('\n')}`)
  assert.deepEqual(unpinned, [], `FP corpus cases not pinned (add tests/parity/pin-signatures/<id>.json in a reviewed diff):\n${unpinned.join('\n')}`)
})

test('mk-c0 parity pin: OOB proof receipts replay their recorded events; R3-05 clean twins confirm, bypass variants reject', () => {
  const oobCases = loadCorpus().filter(c => c.side !== 'retest' && c.paths.proofReceipt && (c.proofReceipt?.oobEvents?.length ?? 0) > 0)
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
  const cases = loadCorpus().filter(c => c.sessionElevationPins)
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
