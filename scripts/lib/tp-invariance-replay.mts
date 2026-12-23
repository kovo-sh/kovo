/**
 * Offline kernel replay of `tests/parity/corpus/*.json` cases for the TP-invariance fuzzer
 * (`scripts/kernel-tp-invariance-fuzzer.mts`).
 *
 * Mirrors the two generic replay paths of `tests/kernel-parity-pin.test.ts`: host-signed transcript + `CompositeProofReceipt`
 * through `verifyCompositeReceipt` (composite cases) and the offline `verifyReceipt` replay (proof-receipt cases). Cases the
 * pin routes through its pin tables (tenancy / intra-tenant RBAC / field-scope) or that need host-minted oracle inputs are
 * not replayable here; the fuzzer's identity gate (untransformed replay must reproduce `expected.confirmed`) drops any case
 * whose verdict this replay cannot reproduce, so a harness divergence is reported, never fuzzed.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../../src/server/composite-receipt.ts'
import type { ImpactStep, RoleName } from '../../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptOobEvent,
  type ReceiptTranscriptEntry,
} from '../../src/server/proof-receipt.ts'
import '../../src/server/terminal-oracle-registry.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../../src/server/verify/replay/composite-grant-helpers.ts'

export const CORPUS_REL = 'tests/parity/corpus'
const SIGNING_KEY = 'mk-tp-invariance-signing-key-13579'
export const REPLAY_ORIGIN = 'http://127.0.0.1:4410'
const BASE_TS = 1_700_000_000_000

export interface CorpusPersona {
  handle: string
  roleLabel: string
  role: RoleName
  tenant: string
  auth: string
  headerName: string
  headerValue: string
}
type HopOverride = { origin?: string; method?: string; pathAndQuery?: string }
export interface CorpusExchange {
  id: string
  arm: 'control' | 'probe' | 'setup' | 'cleanup'
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  mediaType?: string
  responseHeaders: Record<string, string>
  body?: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
  originOverride?: string
  actorRoleLabel?: string
  startedAtOffsetMs?: number
  endedAtOffsetMs?: number
  emittedCapabilities?: string[]
  consumedCapabilities?: string[]
  cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
  replayAttempt?: HostTranscriptEntry['replayAttempt']
  wireCredentialProvenance?: ReceiptTranscriptEntry['wireCredentialProvenance']
  /** Request values the host recorded injecting (sha256 hex; a consumed capability's minted value). */
  injectedRequestDigests?: string[]
  /**
   * The host-stamped persona: `null` is a persona-less send whose principal the host tracks only through the capability
   * it consumed (the live `actorPersona` of a capability-derived probe); absent = the persona or capability-ref fold.
   */
  actorPersona?: null
  hostSeq?: number
}
export interface CorpusComposite {
  causalEdges?: CompositeProofReceipt['causalEdges']
  chainId: string
  terminalVulnClass: string
  oracleFamily?: string
  v8OracleInput?: { family: string; rawInput: Record<string, unknown> }
  capabilityToken?: string
  claimedDelta: string
  singleHop?: boolean
  omitTerminalExchangeId?: boolean
  attackerPersonas?: string[]
  forbiddenShortcutPersonas?: string[]
  hop1TargetOverride?: HopOverride
  hop2TargetOverride?: HopOverride
  preChainControlIds?: string[]
  postChainReadbackIds?: string[]
  terminalExchangeId?: string
  textExportCorroborationIds?: string[]
  replayMode?: 'fresh_clean_replay' | 'one_shot_transcript'
  modeAFailureExchangeId?: string
  hostClocks?: boolean
}
export interface CorpusOobEvent {
  id: string
  canaryId?: string
  token?: string
  targetOrigin?: string | null
  delivered: boolean
  stage?: 'immediate' | 'late'
  latencyMs?: number
  receivedAtOffsetMs: number
  injectedAtOffsetMs?: number
  custodyBoundary?: ReceiptOobEvent['custodyBoundary'] | null
}
export interface CorpusProofReceipt {
  mintRedirectCanary?: boolean
  mintBooleanPair?: unknown
  timingChallenge?: unknown
  browserTraces?: unknown[]
  conservedBalance?: unknown
  vulnClass?: string
  targetMethod?: string
  targetPathAndQuery?: string
  claimedDelta?: string
  oobEvents?: CorpusOobEvent[]
  oobEventIds?: string[]
}
/** The replayable subset of a parity corpus case (every field the two receipt paths read). */
export interface CorpusCase {
  id: string
  side: 'tp' | 'fp' | 'retest'
  archetype: string
  canonicalLabel: { impact?: string }
  paths: Record<string, boolean | undefined>
  expected: { confirmed: boolean }
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
  composite?: CorpusComposite
  proofReceipt?: CorpusProofReceipt
  tenancyPin?: unknown
  /** Declared canary tokens (the cassette view carries its KIS canaries; corpus cases declare them in oracle inputs). */
  canaryValues?: string[]
  /**
   * Host-bound route references of the cassette view (`METHOD /path` operation keys or bare `/path` patterns: the
   * snapshot `opId` and the policy premise `operationKey` / `operationRef` / `pathPattern`), keyed by snapshot field.
   * Routing transforms rewrite them with the wire so the premise names the transformed app's route, as the host would.
   */
  routeRefs?: Record<string, string>
}

/** Kernel verdict of one replay: `reason` is the stable rejection signature (`stage/rejecter` or `proof_receipt/rule:code`). */
export interface ReplayVerdict {
  readonly confirmed: boolean
  readonly reason: string
}

const parseJson = (b: string | undefined): unknown => {
  if (b === undefined) return undefined
  try {
    return JSON.parse(b) as unknown
  } catch {
    return undefined // a non-JSON wire body carries no `json` plane (same as the parity pin)
  }
}

function grantFor(
  personas: readonly CorpusPersona[],
): Parameters<typeof buildCompositeVerifyOptionsFromGrant>[0] {
  const authKind = (a: string): 'bearer' | 'cookie' | 'header' =>
    a === 'bearer' ? 'bearer' : a === 'cookie' ? 'cookie' : 'header'
  return {
    origin: REPLAY_ORIGIN,
    personas: new Map(
      personas.map((p, idx) => [
        p.handle,
        {
          id: `persona-${idx}-${p.handle}`,
          handle: p.handle,
          roleLabel: p.roleLabel,
          originAllowlist: [REPLAY_ORIGIN],
          authKind: authKind(p.auth),
          headerName: p.headerName,
          secret: p.headerValue.replace(/^Bearer\s+/i, ''),
          canaryMarkers: [],
        },
      ]),
    ),
  }
}

function impactStep(
  ex: CorpusExchange,
  p: CorpusPersona | undefined,
  capActor: string | null,
): ImpactStep {
  const json = parseJson(ex.body)
  return {
    id: ex.id,
    arm: ex.arm,
    method: ex.method,
    route: ex.pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery: ex.pathAndQuery,
    status: ex.status,
    actor: {
      handle: p?.handle ?? capActor,
      role: p?.role ?? null,
      tenant: p?.tenant ?? null,
      auth: (p?.auth ?? (capActor ? 'bearer' : 'unknown')) as ImpactStep['actor']['auth'],
      sameSite: null,
    },
    ...(json !== undefined ? { json } : {}),
    body: ex.body,
    ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    requestHeaders: {
      ...(p ? { [p.headerName]: p.headerValue } : {}),
      ...(ex.requestHeaders ?? {}),
    },
    responseHeaders: ex.responseHeaders,
  }
}

function compositeEntries(
  c: CorpusCase,
  comp: CorpusComposite,
  capHandle: string | null,
): HostTranscriptEntry[] {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  let ts = BASE_TS
  return c.exchanges.map((ex, i) => {
    ts = comp.hostClocks ? BASE_TS + (ex.startedAtOffsetMs ?? 0) : ts + 250
    const clock = comp.hostClocks
      ? { startedAt: ts, endedAt: BASE_TS + (ex.endedAtOffsetMs ?? 0) }
      : {}
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const emitted =
      ex.emittedCapabilities ?? (capHandle && ex.id === 'hop1_ex' ? [capHandle] : undefined)
    const consumed =
      ex.consumedCapabilities ?? (capHandle && ex.id === 'hop2_prb' ? [capHandle] : undefined)
    const capActor = !p && consumed?.length ? consumed[0]! : null
    const base: HostTranscriptEntry = {
      exchangeId: ex.id,
      step: impactStep(ex, p, capActor),
      seq: i + 1,
      origin: ex.originOverride ?? REPLAY_ORIGIN,
      timestampMs: ts,
      actorPersona: ex.actorPersona === null ? null : (p?.handle ?? capActor),
      actorRoleLabel:
        ex.actorRoleLabel !== undefined ? ex.actorRoleLabel || null : (p?.roleLabel ?? null),
      cleanSession: true,
      ...(emitted?.length ? { emittedCapabilities: emitted } : {}),
      ...(consumed?.length ? { consumedCapabilities: consumed } : {}),
      ...(ex.cryptoAttestations ? { cryptoAttestations: ex.cryptoAttestations } : {}),
      ...(ex.replayAttempt ? { replayAttempt: ex.replayAttempt } : {}),
      ...(ex.wireCredentialProvenance
        ? { wireCredentialProvenance: ex.wireCredentialProvenance }
        : {}),
      ...(ex.injectedRequestDigests?.length
        ? { injectedRequestDigests: ex.injectedRequestDigests }
        : {}),
      ...clock,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
}

type Hop = CompositeProofReceipt['hops'][number]
function hop(
  id: string,
  t: CorpusExchange,
  o: HopOverride | undefined,
  ids: string[],
  delta: string,
  caps: [string[], string[]],
): Hop {
  return {
    hopId: id,
    surface: 'http',
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: delta,
    target: {
      origin: o?.origin ?? REPLAY_ORIGIN,
      method: o?.method ?? t.method,
      pathAndQuery: o?.pathAndQuery ?? t.pathAndQuery,
    },
    producedCapabilities: caps[0],
    consumedCapabilities: caps[1],
  }
}

function compositeReceipt(
  c: CorpusCase,
  comp: CorpusComposite,
  capHandle: string | null,
): CompositeProofReceipt | null {
  const corrob = comp.textExportCorroborationIds ?? []
  const impact = (
    hopId: string,
    termId: string,
    pre: string[],
    post: string[],
  ): CompositeProofReceipt['terminalImpact'] => ({
    terminalHopId: hopId,
    ...(comp.omitTerminalExchangeId ? {} : { terminalExchangeId: termId }),
    claimedImpact: comp.claimedDelta,
    summary: comp.claimedDelta,
    preChainControlExchangeIds: pre,
    postChainReadbackExchangeIds: post,
    ...(corrob.length > 0 ? { textExportCorroborationExchangeIds: corrob } : {}),
    ...(comp.modeAFailureExchangeId ? { modeAFailureExchangeId: comp.modeAFailureExchangeId } : {}),
    ...(comp.v8OracleInput
      ? {
          oracleFamily: comp.v8OracleInput
            .family as CompositeProofReceipt['terminalImpact']['oracleFamily'],
          oracleInput: comp.v8OracleInput.rawInput,
        }
      : {}),
  })
  const replayMode = comp.replayMode ?? 'fresh_clean_replay'
  if (comp.singleHop) {
    const last = c.exchanges.at(-1)
    if (!last) return null
    const term = c.exchanges.find(e => e.id === (comp.terminalExchangeId ?? last.id)) ?? last
    const pre =
      comp.preChainControlIds ?? c.exchanges.filter(e => e.arm === 'control').map(e => e.id)
    const post = comp.postChainReadbackIds ?? []
    const skip = (id: string): boolean =>
      pre.includes(id) ||
      post.includes(id) ||
      corrob.includes(id) ||
      id === comp.modeAFailureExchangeId
    const hopIds = c.exchanges.filter(e => !skip(e.id)).map(e => e.id)
    const ids = hopIds.length > 0 ? hopIds : [term.id]
    const hops = [hop('hop_1', term, comp.hop1TargetOverride, ids, comp.claimedDelta, [[], []])]
    return {
      chainId: comp.chainId,
      terminalVulnClass: comp.terminalVulnClass,
      causalEdges: [],
      replayMode,
      hops,
      terminalImpact: impact('hop_1', term.id, pre, post),
    }
  }
  const h1 = c.exchanges.find(e => e.id === 'hop1_ex')
  const h2 = c.exchanges.find(e => e.id === 'hop2_prb')
  if (!h1 || !h2) return null
  const h2c = c.exchanges.find(e => e.id === 'hop2_ctl')
  const isHop1Extra = (id: string): boolean =>
    id.startsWith('hop1_') && id !== 'hop1_ex' && !corrob.includes(id)
  const h1Ids = [h1.id, ...c.exchanges.filter(e => isHop1Extra(e.id)).map(e => e.id)]
  const caps = capHandle ? [capHandle] : []
  const edge = {
    fromHopId: 'hop_1',
    toHopId: 'hop_2',
    kind: 'value_binding' as const,
    sourceExchangeId: h1.id,
    targetExchangeId: h2.id,
  }
  return {
    chainId: comp.chainId,
    terminalVulnClass: comp.terminalVulnClass,
    replayMode,
    hops: [
      hop('hop_1', h1, comp.hop1TargetOverride, h1Ids, 'Minted cross-tenant capability handle.', [
        caps,
        [],
      ]),
      hop(
        'hop_2',
        h2,
        comp.hop2TargetOverride,
        h2c ? [h2c.id, h2.id] : [h2.id],
        comp.claimedDelta,
        [[], caps],
      ),
    ],
    causalEdges: comp.causalEdges ?? (capHandle ? [{ ...edge, capabilityHandle: capHandle }] : []),
    terminalImpact: impact(
      'hop_2',
      h2.id,
      comp.preChainControlIds ?? (h2c ? [h2c.id] : []),
      comp.postChainReadbackIds ?? [],
    ),
  }
}

function compositeVerdict(c: CorpusCase, comp: CorpusComposite): ReplayVerdict {
  const capHandle = comp.capabilityToken ? `cap:hop_1:${comp.capabilityToken}` : null
  const receipt = compositeReceipt(c, comp, capHandle)
  if (receipt === null) return { confirmed: false, reason: 'replay/missing_hop_exchange' }
  const hostOpts = buildCompositeVerifyOptionsFromGrant(grantFor(c.personas))
  const res = verifyCompositeReceipt(
    receipt,
    { entries: compositeEntries(c, comp, capHandle) },
    {
      ...(hostOpts?.accountAliases ? hostOpts : {}),
      signingKey: SIGNING_KEY,
      ...(comp.attackerPersonas ? { attackerPersonas: comp.attackerPersonas } : {}),
      ...(comp.forbiddenShortcutPersonas
        ? { forbiddenShortcutPersonas: comp.forbiddenShortcutPersonas }
        : {}),
    },
  )
  return {
    confirmed: res.confirmed,
    reason: res.confirmed ? 'confirmed' : `${res.failedStage ?? ''}/${res.rejectedBy ?? '-'}`,
  }
}

function receiptOobEvents(events: readonly CorpusOobEvent[]): ReceiptOobEvent[] {
  return events.map(e => ({
    id: e.id,
    delivered: e.delivered,
    receivedAtMs: BASE_TS + e.receivedAtOffsetMs,
    ...(e.canaryId !== undefined ? { canaryId: e.canaryId } : {}),
    ...(e.token !== undefined ? { token: e.token } : {}),
    ...(e.targetOrigin !== undefined ? { targetOrigin: e.targetOrigin } : {}),
    ...(e.stage !== undefined ? { stage: e.stage } : {}),
    ...(e.latencyMs !== undefined ? { latencyMs: e.latencyMs } : {}),
    ...(e.injectedAtOffsetMs !== undefined ? { injectedAtMs: BASE_TS + e.injectedAtOffsetMs } : {}),
    ...(e.custodyBoundary ? { custodyBoundary: e.custodyBoundary } : {}),
  }))
}

function proofReceiptVerdict(c: CorpusCase, pr: CorpusProofReceipt): ReplayVerdict {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  const entries: ReceiptTranscriptEntry[] = c.exchanges.map((ex, idx) => ({
    exchangeId: ex.id,
    seq: ex.hostSeq ?? idx + 1,
    origin: ex.originOverride ?? REPLAY_ORIGIN,
    timestampMs: BASE_TS + idx * 100,
    ...(ex.wireCredentialProvenance
      ? { wireCredentialProvenance: ex.wireCredentialProvenance }
      : {}),
    step: impactStep(ex, ex.persona ? byHandle.get(ex.persona) : undefined, null),
  }))
  const probeEx = c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges.at(-1)
  if (!probeEx) return { confirmed: false, reason: 'replay/empty_transcript' }
  const receipt: ProofReceipt = {
    vulnClass: (pr.vulnClass ?? 'auth_bypass') as ProofReceipt['vulnClass'],
    target: {
      origin: REPLAY_ORIGIN,
      method: pr.targetMethod ?? probeEx.method,
      pathAndQuery: pr.targetPathAndQuery ?? probeEx.pathAndQuery,
    },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: pr.oobEventIds ?? (pr.oobEvents ?? []).map(e => e.id),
    claimedDelta: pr.claimedDelta ?? c.canonicalLabel.impact ?? c.id,
  }
  const oobEvents = receiptOobEvents(pr.oobEvents ?? [])
  const res = verifyReceipt(receipt, { entries, ...(oobEvents.length > 0 ? { oobEvents } : {}) })
  return {
    confirmed: res.confirmed,
    reason: res.confirmed
      ? 'confirmed'
      : `proof_receipt/${res.rule ?? '-'}:${res.failureCode ?? '-'}`,
  }
}

/** Needs host-minted oracle inputs (boolean pair, timing, redirect canary, browser trace, conserved balance): not replayable. */
const needsHostMinted = (pr: CorpusProofReceipt): boolean =>
  Boolean(
    pr.mintBooleanPair ||
    pr.timingChallenge ||
    pr.mintRedirectCanary ||
    pr.browserTraces?.length ||
    pr.conservedBalance,
  )

/** Replay route of a case: composite receipt, proof receipt, or `null` (pin-table / host-minted: outside this replay). */
export function replayRoute(c: CorpusCase): 'composite' | 'proof_receipt' | null {
  if (c.tenancyPin !== undefined) return null
  if (c.paths.composite && c.composite) return 'composite'
  if (c.paths.proofReceipt && c.proofReceipt && !needsHostMinted(c.proofReceipt))
    return 'proof_receipt'
  return null
}

/** Replays one case through the untouched kernel. A case outside both routes fails closed (never confirms). */
export function replayCase(c: CorpusCase): ReplayVerdict {
  const route = replayRoute(c)
  if (route === 'composite' && c.composite) return compositeVerdict(c, c.composite)
  if (route === 'proof_receipt' && c.proofReceipt) return proofReceiptVerdict(c, c.proofReceipt)
  return { confirmed: false, reason: 'replay/unroutable' }
}

/** Oracle family label for death-map ranking: the case's declared terminal class / receipt class. */
export function oracleFamilyOf(c: CorpusCase): string {
  const comp = c.composite
  if (comp)
    return comp.oracleFamily && comp.oracleFamily !== 'none'
      ? comp.oracleFamily
      : comp.terminalVulnClass
  return c.proofReceipt?.vulnClass ?? 'auth_bypass'
}

/** Every corpus case file (sorted, auto-discovered; no hand-maintained registry). */
export function loadCorpus(root: string): CorpusCase[] {
  const dir = join(root, CORPUS_REL)
  return readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(dir, f), 'utf8')) as CorpusCase)
}
