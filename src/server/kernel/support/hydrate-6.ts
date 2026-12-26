import { isHttp2xx as is2xx, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import type { SessionCustodyCarrier } from '../../core/ports/session-custody-port.ts'
import { sameEntryOperation } from './observed-operation.ts'
import { creditsCleanAblation } from './hydrated-entry-primitives.ts'
import type { CustodyOf } from './session-custody.ts'
import { shannonEntropy } from './signed-url-parse.ts'
import { hostBefore, sealHost, type HostPoint } from './transcript-host-view.ts'
import { stepMutatesState, stepReadsState } from '../../oracle-invariants.ts'
import {
  isPreCreationNonexistenceControl,
  normalizeTerminalVulnClass,
  originsAgree,
  resolveEntityLessReadStateTransition,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import {
  type StrRec,
  type HEntry,
  type HydratableOobEvent,
  type HydratableBrowserTrace,
  type OptStr,
  type CapOriginIndex,
  normLow,
  isFiniteTs,
  byId,
  mapIds,
  buildCapOriginIndex,
  actorOfEntry,
  entryRoute,
} from './hydrate-1.ts'
import {
  findConflictingOracleInputKeys,
  normalizeV8OracleInputKeys,
  ANON_HANDLE_RE,
} from './hydrate-2.ts'
import { inferV8OracleFamilyDetailed } from './hydrate-3.ts'
import {
  V8_VALID_FAMILY_SET,
  V8_VALID_FAMILIES,
  DAG_CAP_RE,
  DAG_ISO_DATE_RE,
  entryCarriesRequestToken,
  entryMatchesEntity,
  canonicalNonAuthQuery,
  DAG_AB_DENY,
} from './hydrate-5.ts'

export function resolveV8OracleFamilyOrDiagnostic(
  oracleFamily: V8OracleFamily | undefined,
  normCls: string,
  explicitInput: StrRec | undefined,
):
  | { ok: true; family: V8OracleFamily | null; inferred: boolean }
  | { ok: false; reason: string; rejectedBy: string; missingEvidence: string[] } {
  if (explicitInput) {
    const conflicts = findConflictingOracleInputKeys(explicitInput)
    if (conflicts.length > 0)
      return {
        ok: false,
        rejectedBy: 'v8_oracle_conflicting_keys',
        missingEvidence: ['deduplicated_oracle_input_keys'],
        reason:
          `v8_oracle_failed (conflicting_oracle_input_keys): terminalImpact.oracleInput contains conflicting duplicate values ` +
          `for normalized keys (${conflicts.join(', ')}) — supply each field under a single canonical spelling.`,
      }
  }
  if (oracleFamily) return { ok: true, family: oracleFamily, inferred: false }
  const normalizedCls = normalizeTerminalVulnClass(normCls)
  if (V8_VALID_FAMILY_SET.has(normalizedCls))
    return { ok: true, family: normalizedCls as V8OracleFamily, inferred: false }
  if (!explicitInput) return { ok: true, family: null, inferred: false }
  const normIn = normalizeV8OracleInputKeys(explicitInput),
    inf = inferV8OracleFamilyDetailed(normIn)
  if (inf.kind === 'matched') return { ok: true, family: inf.family, inferred: true }
  const validList = V8_VALID_FAMILIES.join(' | ')
  const failMissing = (code: string, msg: string) => ({
    ok: false as const,
    rejectedBy: 'v8_oracle_family_missing',
    missingEvidence: ['terminalImpact.oracleFamily'],
    reason: `v8_oracle_failed (${code}): terminalImpact.oracleInput supplied without terminalImpact.oracleFamily ${msg}`,
  })
  if (inf.kind === 'ambiguous') {
    return failMissing(
      'ambiguous_oracle_input',
      `matched multiple v8 oracle families (${inf.families.join(', ')}) — ` +
        `specify terminalImpact.oracleFamily explicitly (${validList}) and supply fields for a single family.`,
    )
  }
  return failMissing(
    'unmapped_oracle_input',
    `did not match any v8 oracle family schema — specify terminalImpact.oracleFamily explicitly (${validList}) or remove oracleInput.`,
  )
}
export interface DagHop {
  hopId: string
  exchangeIds: string[]
  oobEventIds: string[]
  browserTraceIds: string[]
  entityId?: string
}
export interface DagEdge {
  kind: string
  fromHopId: string
  toHopId: string
  [k: string]: unknown
}
export interface DagRcpt<H extends DagHop = DagHop, E extends DagEdge = DagEdge> {
  hops: H[]
  causalEdges: E[]
  terminalImpact: {
    terminalHopId: string
    preChainControlExchangeIds: string[]
    postChainReadbackExchangeIds: string[]
    [k: string]: unknown
  }
}
export interface DagEntry extends HEntry, SessionCustodyCarrier {
  origin?: string
  replayAttempt?: 'mode_a' | 'ablation_control' | 'primary'
}
interface DagOob extends HydratableOobEvent {
  canaryId?: string
  callbackId?: string
  correlationIds?: readonly string[]
}
interface DagTrace extends HydratableBrowserTrace {
  sinks?: readonly string[]
  correlationIds?: readonly string[]
}
export interface DagTx<T extends DagEntry = DagEntry> {
  entries?: readonly T[]
  oobEvents?: readonly DagOob[]
  browserTraces?: readonly DagTrace[]
}
export interface DagHelpers<T> {
  normRouteFam: (p: OptStr, eid?: string) => string
  sameCredIdentity: (a: T, b: T, capIdx: CapOriginIndex) => boolean
  probeActorOf: (e: T, capIdx: CapOriginIndex) => string | null
  isLoginCap: (cap: string, capIdx: CapOriginIndex) => boolean
  /** L9-05 K1: verified session custody of an exchange. */
  custodyOf: CustodyOf
}
export const dagCanReach = (
  outAdj: ReadonlyMap<string, readonly string[]>,
  start: string,
  goal: string,
): boolean => {
  if (start === goal) return true
  const seen = new Set([start]),
    q = [start]
  while (q.length > 0)
    for (const n of outAdj.get(q.shift()!) ?? []) {
      if (n === goal) return true
      if (!seen.has(n)) {
        seen.add(n)
        q.push(n)
      }
    }
  return false
}
export const dagReachesTerminal = (
  hops: readonly DagHop[],
  termHopId: string,
  outAdj: ReadonlyMap<string, readonly string[]>,
): Set<string> => {
  const rev = new Map<string, string[]>(hops.map(h => [h.hopId, []]))
  for (const [f, ts] of outAdj) for (const t of ts) rev.get(t)?.push(f)
  const reach = new Set([termHopId]),
    q = [termHopId]
  while (q.length > 0)
    for (const p of rev.get(q.shift()!) ?? [])
      if (!reach.has(p)) {
        reach.add(p)
        q.push(p)
      }
  return reach
}
export const isDagExecArm = (e: DagEntry, isTerm = false): boolean =>
  e.step.arm === 'probe' || (!isTerm && e.step.arm === 'setup')
export const isHighEntropyUrlTok = (raw: string): boolean => {
  const t = raw.trim()
  if (DAG_CAP_RE.test(t)) return true
  if (
    t.length < 16 ||
    t.length > 2048 ||
    /\s/.test(t) ||
    /\[redacted/i.test(t) ||
    DAG_ISO_DATE_RE.test(t)
  )
    return false
  return new Set(t).size >= 8 && shannonEntropy(t) >= 3.0
}
export function tokenAppearedBeforeSrc<T extends DagEntry>(
  tok: string,
  digest: string,
  src: T,
  allEntries: readonly T[],
  hostTx: DagTx<T>,
  collectDigests: (e: T, side: 'request' | 'response') => Set<string>,
  before: (a: HostPoint, b: HostPoint) => boolean,
): boolean {
  const tl = tok.toLowerCase(),
    srcTs = src.timestampMs!,
    hasTok = (xs: readonly OptStr[] | undefined) => (xs ?? []).some(x => normLow(x) === tl)
  const hasDig = (xs: readonly string[] | undefined) =>
    (xs ?? []).some(x => x.toLowerCase() === digest)
  const hasHdrTok = (e: T) =>
    Object.values(e.step.requestHeaders ?? {}).some(
      v => Array.isArray(v) && v.some(x => typeof x === 'string' && x.includes(tok)),
    )
  const inReq = (e: T) =>
    collectDigests(e, 'request').has(digest) || entryCarriesRequestToken(e, tok) || hasHdrTok(e)
  if (inReq(src) || hasTok([src.entityId, ...(src.correlationIds ?? [])])) return true
  for (const o of allEntries) {
    if (o.exchangeId === src.exchangeId || before(src, o)) continue
    if (
      hasTok([o.entityId, ...(o.correlationIds ?? [])]) ||
      inReq(o) ||
      collectDigests(o, 'response').has(digest) ||
      (typeof o.step.body === 'string' && o.step.body.includes(tok))
    )
      return true
  }
  for (const o of hostTx.oobEvents ?? []) {
    if (
      (!isFiniteTs(o.receivedAtMs) || o.receivedAtMs <= srcTs) &&
      (hasTok([o.token, o.canaryId, o.callbackId, ...(o.correlationIds ?? [])]) ||
        hasDig(o.observedValueDigests))
    )
      return true
  }
  for (const tr of hostTx.browserTraces ?? []) {
    if (
      (!isFiniteTs(tr.timestampMs) || tr.timestampMs <= srcTs) &&
      (hasTok(tr.correlationIds) || hasDig(tr.observedValueDigests))
    )
      return true
  }
  return false
}
export function partitionNonCausalControlHops<
  H extends DagHop,
  E extends DagEdge,
  R extends DagRcpt<H, E>,
>(
  receipt: R,
  hostTx: DagTx,
  explicitEdgeCount: number,
): { causalReceipt: R; excludedControlHopIds: string[]; explicitEdgeCount: number } {
  const termHopId = receipt.terminalImpact.terminalHopId
  if (receipt.hops.length <= 1 || !receipt.hops.some(h => h.hopId === termHopId)) {
    return { causalReceipt: receipt, excludedControlHopIds: [], explicitEdgeCount }
  }
  const entriesById = byId(hostTx.entries, e => e.exchangeId),
    termHop = receipt.hops.find(h => h.hopId === termHopId)!
  const termTs = mapIds(termHop.exchangeIds, entriesById)
    .filter(e => isDagExecArm(e, true) && isFiniteTs(e.timestampMs))
    .map(e => e.timestampMs!)
  const termMaxTs = termTs.length > 0 ? Math.max(...termTs) : null
  const postRbSet = new Set(receipt.terminalImpact.postChainReadbackExchangeIds),
    outHops = new Set(receipt.causalEdges.map(e => e.fromHopId))
  const excluded = new Set<string>(),
    demoted: string[] = []
  for (const hop of receipt.hops) {
    if (
      hop.hopId === termHopId ||
      outHops.has(hop.hopId) ||
      hop.oobEventIds.length > 0 ||
      hop.browserTraceIds.length > 0 ||
      hop.exchangeIds.length === 0
    )
      continue
    const entries = mapIds(hop.exchangeIds, entriesById)
    if (entries.length !== hop.exchangeIds.length) continue
    const isCtrl = entries.every(
      e => e.step.arm === 'control' || e.replayAttempt === 'ablation_control',
    )
    const isRb =
      !isCtrl &&
      entries.every(
        e =>
          postRbSet.has(e.exchangeId) &&
          stepReadsState(e.step) &&
          (e.step.arm === 'control' ||
            e.step.evidenceRole === 'post_chain_readback' ||
            e.evidenceRole === 'post_chain_readback' ||
            (isFiniteTs(e.timestampMs) && termMaxTs !== null && e.timestampMs >= termMaxTs)),
      )
    if (!isCtrl && !isRb) continue
    excluded.add(hop.hopId)
    if (isCtrl)
      for (const e of entries) if (isHttpDeniedOrNotFound(e.step.status)) demoted.push(e.exchangeId)
  }
  if (excluded.size === 0)
    return { causalReceipt: receipt, excludedControlHopIds: [], explicitEdgeCount }
  const keep = (e: E) => !excluded.has(e.fromHopId) && !excluded.has(e.toHopId)
  const expKept = receipt.causalEdges.slice(0, explicitEdgeCount).filter(keep),
    autoKept = receipt.causalEdges.slice(explicitEdgeCount).filter(keep)
  const mergedPre = [...receipt.terminalImpact.preChainControlExchangeIds]
  for (const id of demoted) if (!mergedPre.includes(id)) mergedPre.push(id)
  return {
    causalReceipt: {
      ...receipt,
      hops: receipt.hops.filter(h => !excluded.has(h.hopId)),
      causalEdges: [...expKept, ...autoKept],
      terminalImpact: { ...receipt.terminalImpact, preChainControlExchangeIds: mergedPre },
    },
    excludedControlHopIds: [...excluded],
    explicitEdgeCount: expKept.length,
  }
}
export const buildOwnerMap = <H extends DagHop>(
  hops: readonly H[],
  pick: (h: H) => readonly string[],
): Map<string, string> => {
  const m = new Map<string, string>()
  for (const h of hops) for (const id of pick(h)) if (!m.has(id)) m.set(id, h.hopId)
  return m
}
export const ownedIds = (
  hopId: string,
  ids: readonly string[],
  owner: ReadonlyMap<string, string>,
): string[] => ids.filter(id => owner.get(id) === hopId)

export function inferFixedPointStateTransitions<
  H extends DagHop,
  E extends DagEdge,
  R extends DagRcpt<H, E>,
  T extends DagEntry,
>(
  rcpt: R,
  entriesById: ReadonlyMap<string, T>,
  exsOf: (h: H) => T[],
  outAdj: ReadonlyMap<string, readonly string[]>,
  tryAppend: (edge: DagEdge) => boolean,
  hp: DagHelpers<T>,
): void {
  const termId = rcpt.terminalImpact.terminalHopId,
    hopExs = new Set(rcpt.hops.flatMap(h => h.exchangeIds))
  const preIds = new Set(rcpt.terminalImpact.preChainControlExchangeIds),
    capIdx = buildCapOriginIndex(entriesById.values(), ANON_HANDLE_RE)
  const all = [...entriesById.values()],
    before = hostBefore(sealHost(all)),
    ownedOk = (h: H, isTerm: boolean, mutOnly: boolean): T[] =>
      exsOf(h).filter(
        e =>
          isDagExecArm(e, isTerm) &&
          is2xx(e.step.status) &&
          isFiniteTs(e.timestampMs) &&
          (!mutOnly || stepMutatesState(e.step)),
      )
  for (let pass = 0; pass < rcpt.hops.length; pass++) {
    const reaches = dagReachesTerminal(rcpt.hops, termId, outAdj),
      orphans = rcpt.hops.filter(h => !reaches.has(h.hopId))
    if (orphans.length === 0) break
    let changed = false
    for (const hopA of [...orphans].reverse()) {
      const fromExs = ownedOk(hopA, false, true)
      if (fromExs.length === 0) continue
      for (const hopB of rcpt.hops.filter(h => h.hopId !== hopA.hopId && reaches.has(h.hopId))) {
        const toExs = ownedOk(hopB, hopB.hopId === termId, false)
        const pair = fromExs.flatMap(f => toExs.filter(t => before(f, t)).map(t => ({ f, t })))[0]
        if (!pair) continue
        const pairExIds = new Set([...hopA.exchangeIds, ...hopB.exchangeIds])
        const cands = [
          ...new Set(
            [pair.f.entityId, pair.t.entityId]
              .filter((x): x is string => Boolean(x?.trim()))
              .map(x => x.trim()),
          ),
        ]
        const sEid = cands.find(
          eid => entryMatchesEntity(pair.f, eid) && entryMatchesEntity(pair.t, eid),
        )
        const addEdge = (eid: string, abId: string): boolean =>
          tryAppend({
            kind: 'state_transition_binding',
            fromHopId: hopA.hopId,
            toHopId: hopB.hopId,
            entityId: eid,
            ablationExchangeIds: [abId],
          })
        if (!sEid) {
          const el = resolveEntityLessReadStateTransition({
            fromEx: pair.f,
            ...(hopA.entityId === undefined ? {} : { fromHopEntityId: hopA.entityId }),
            toEx: pair.t,
            isTerminalTo: hopB.hopId === termId,
            allEntries: all,
            pairExIds,
            allHopExIds: hopExs,
            preCtrlIds: preIds,
            normRouteFam: hp.normRouteFam,
            sameCredIdentity: (a, b) => hp.sameCredIdentity(a, b, capIdx),
            probeActorOf: e => hp.probeActorOf(e, capIdx),
            isLoginCap: c => hp.isLoginCap(c, capIdx),
            canonicalNonAuthQuery,
            custodyOf: hp.custodyOf,
          })
          if (el && addEdge(el.entityId, el.ablationExchangeId)) {
            changed = true
            break
          }
          continue
        }
        const toCap = Boolean(
            actorOfEntry(pair.t)?.startsWith('cap:') ||
            (pair.t.consumedCapabilities?.length ?? 0) > 0 ||
            (pair.t.cryptoAttestations?.length ?? 0) > 0,
          ),
          toFam = hp.normRouteFam(entryRoute(pair.t), sEid)
        const isCleanAb = (ab: T): boolean => {
          const abM = entryMatchesEntity(ab, sEid)
          if (
            pairExIds.has(ab.exchangeId) ||
            (!preIds.has(ab.exchangeId) && hopExs.has(ab.exchangeId)) ||
            !creditsCleanAblation(ab, pair.t, hp.custodyOf) ||
            (ab.step.arm !== 'control' && ab.replayAttempt !== 'ablation_control') ||
            typeof ab.step.status !== 'number' ||
            !DAG_AB_DENY.has(ab.step.status) ||
            !originsAgree(ab, pair.t) ||
            isPreCreationNonexistenceControl(ab, !abM ? ab.entityId : sEid, all, !abM)
          ) {
            return false
          }
          const abRaw = actorOfEntry(ab),
            toRaw = actorOfEntry(pair.t),
            toAuth = Boolean(toRaw && !ANON_HANDLE_RE.test(toRaw))
          if (abRaw?.startsWith('cap:') && abRaw !== toRaw && !hp.isLoginCap(abRaw, capIdx))
            return false
          if (!toCap && toAuth && abRaw !== null && !hp.sameCredIdentity(ab, pair.t, capIdx))
            return false
          return (
            abM ||
            (Boolean(toFam) &&
              hp.normRouteFam(entryRoute(ab), ab.entityId ?? sEid) === toFam &&
              sameEntryOperation(ab, pair.t)) // BH87: the ablation is the read's decoded operation
          )
        }
        const ab =
          all.find(e => preIds.has(e.exchangeId) && isCleanAb(e)) ??
          all.find(e => e.replayAttempt === 'ablation_control' && isCleanAb(e)) ??
          all.find(isCleanAb)
        if (ab && addEdge(sEid, ab.exchangeId)) {
          changed = true
          break
        }
      }
    }
    if (!changed) break
  }
}
