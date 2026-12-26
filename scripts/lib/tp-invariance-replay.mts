/**
 * Offline kernel replay of `tests/parity/corpus/*.json` cases for the TP-invariance fuzzer
 * (`scripts/kernel-tp-invariance-fuzzer.mts`).
 *
 * Runs the two generic replay paths of `tests/kernel-parity-pin.test.ts` over the shared corpus entry builder
 * (`corpus-entry-builder.mts`): host-signed transcript + `CompositeProofReceipt`
 * through `verifyCompositeReceipt` (composite cases) and the offline `verifyReceipt` replay (proof-receipt cases). Cases the
 * pin routes through its pin tables (tenancy / intra-tenant RBAC / field-scope) or that need host-minted oracle inputs are
 * not replayable here; the fuzzer's identity gate (untransformed replay must reproduce `expected.confirmed`) never fuzzes a
 * case whose verdict this replay cannot reproduce: a dropped TP is reported and a confirming clean twin fails the run.
 *
 * KIS-native seeds ({@link kisSeedsOf}): every `causalSealerPins` request of the same corpus files, captured as the
 * `schemaVersion: 3` causal capsule a live settlement persists and judged by `observeCapsule` (`clean-twin-obligation.mts`) through both kernel
 * entrypoints. They carry the benign-noise lane and share nothing with the two receipt paths.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

import {
  verifyCompositeReceipt,
  type CompositeProofReceipt,
} from '../../src/server/composite-receipt.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptOobEvent,
} from '../../src/server/proof-receipt.ts'
import '../../src/server/terminal-oracle-registry.ts'
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import { captureCausalProofSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { withSinkCustody } from '../../tests/helpers/browser-sink-custody.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../../tests/helpers/composite-grant-test-options.ts'
import {
  BASE_TS,
  compositeEntries,
  proofReceiptEntries,
  REPLAY_ORIGIN,
  type CorpusExchange,
  type CorpusPersona,
} from './corpus-entry-builder.mts'
import type { FuzzSubject } from './clean-twin-subject.mts'

export { REPLAY_ORIGIN, type CorpusExchange, type CorpusPersona }

export const CORPUS_REL = 'tests/parity/corpus'
const SIGNING_KEY = 'mk-tp-invariance-signing-key-13579'

type HopOverride = { origin?: string; method?: string; pathAndQuery?: string }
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
export interface CausalSealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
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
  /** Recorded `kernel.evaluateCausalProof` requests, each with its pinned side (the KIS-native seeds). */
  causalSealerPins?: readonly CausalSealerPin[]
  /** Declared canary tokens (the cassette view carries its KIS canaries; corpus cases declare them in oracle inputs). */
  canaryValues?: string[]
  /**
   * Host-bound route references of the cassette view (`METHOD /path` operation keys or bare `/path` patterns: the
   * snapshot `opId` and the policy premise `operationKey` / `operationRef` / `pathPattern`), keyed by snapshot field.
   * Routing transforms rewrite them with the wire so the premise names the transformed app's route, as the host would.
   */
  routeRefs?: Record<string, string>
}

/** Kernel verdict of one replay: `reason` is the stable rejection signature (`stage/rejecter` or `proof_receipt/rule:code[:reasonCode]`). */
export interface ReplayVerdict {
  readonly confirmed: boolean
  readonly reason: string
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
    { entries: compositeEntries(c, comp.hostClocks ?? false, capHandle, SIGNING_KEY) },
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
  const entries = proofReceiptEntries(c)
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
  if (res.confirmed) return { confirmed: true, reason: 'confirmed' }
  // Host-emitted structured reason codes (`<snake_code>: ...`) refine the coarse failure code, as in the pinned signature.
  const reasonCode = /^([a-z][a-z0-9]*(?:_[a-z0-9]+)+):/.exec(res.reason)?.[1]
  const code = `${res.failureCode ?? '-'}${reasonCode ? `:${reasonCode}` : ''}`
  return { confirmed: false, reason: `proof_receipt/${res.rule ?? '-'}:${code}` }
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

// ---------------------------------------------------------------- KIS-native causal seeds
const kernel = createKernel()

/** One recorded causal proof; `capture` seals its capsule on demand (a sampled run captures only the seeds it draws). */
export interface KisSeed {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly family: string
  readonly capture: () => FuzzSubject
}

/** Every causal sealer pin of `cases`, in corpus order. A `browser_exec` pin gets its host sink custody attached. */
export function kisSeedsOf(cases: readonly CorpusCase[]): KisSeed[] {
  return cases.flatMap(c =>
    (c.causalSealerPins ?? []).map(pin => ({
      id: `${c.id}#${pin.id}`,
      side: pin.side,
      family: pin.request.family,
      capture: (): FuzzSubject => {
        const request =
          pin.request.family === 'browser_exec' ? withSinkCustody(pin.request) : pin.request
        const snapshot = captureCausalProofSnapshot(request, kernel.evaluateCausalProof(request))
        return { kind: 'kis', snapshot }
      },
    })),
  )
}
