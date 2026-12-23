import { isHttp2xx as is2xx } from '../fact-graph/predicates.ts'
import {
  SKIP_HDR_NAMES,
  resolveCompositeTerminalExchange,
  transcriptHostAfter,
} from '../../composite-terminal.ts'
import { textExportCorroborationCitationError as corrobErr } from '../support/text-export-evidence.ts'
import { foldStatus, outcomeIsAblationDenial } from '../support/typed-outcome.ts'
import * as HO from '../support/host-order.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { walkJsonLeavesBounded, type BoundedJsonResult } from '../support/bounded-json-walk.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import * as SC from '../invariants/impact-step-custody.ts'
import { sha256Hex, edgeTargetEntries, verifyHostRecordSignature } from '../invariants/index.ts'
import { isProtocolSucceedingEntry as isSuccProbe } from '../invariants/victim-setup-idor.ts'
import type { ProofReceipt } from '../../proof-receipt.ts'
import { evaluateOriginParity } from '../../v8-oracle-families.ts'
import {
  collectUrlParamTokens,
  entryMatchesCorrelation,
  type CapOriginIndex,
} from '../../v8-oracle-hydrate.ts'
import {
  lc,
  type Ex,
  type StrSet,
  isBindingLeafToken,
  type HopReceipt,
  type CausalEdgeBinding,
  type HostSignedTranscript,
  type CompositeProofReceipt,
  no,
  OK,
  type StrArr,
  type StrOpt,
  type HostSignableRecord,
  type HostBrowserTrace,
  type HostOobEvent,
  normOrigin,
  matchesHopPath,
  type StrMaybe,
  isExecArm,
  isCtrlArm,
  emittedCapsOf,
  type CausalEdgeKind,
  type VerifiedEdgeResult,
  type AnyRec,
  isFiniteTs,
  sameCredIdentity,
  SHA256_RE,
  type HostAsyncPollRecord,
  validPivotOob,
  validPivotTrace,
} from './composite-receipt-1.ts'

/** QA-799f24772 n13: every string leaf (trimmed, 1..2048 chars) within the registered kernel JSON walk ceilings. A seen
 *  leaf is conclusive (bind keeps the prefix); `exhausted` means an unseen remainder, so a veto superset fails closed. */
const boundedLeaves = (v: unknown, out: Set<string>): BoundedJsonResult<boolean> =>
  walkJsonLeavesBounded(v, ({ value }) => {
    const t = typeof value === 'string' ? value.trim() : ''
    if (t.length > 0 && t.length <= 2048) out.add(t)
    return false
  })
/** `false` only when a parsed JSON value could not be walked whole (unparseable text is not JSON: nothing to walk). */
const tryCollectJsonLeaves = (raw: string, out: Set<string>): boolean => {
  const t = raw.trim()
  if (!/^[\[{]/.test(t)) return true
  let parsed: unknown
  try {
    parsed = JSON.parse(t) as unknown
  } catch {
    return true
  }
  return boundedLeaves(parsed, out).kind === 'ok'
}
const collectRawTextLeaves = (text: string, leaves: Set<string>): boolean => {
  let whole = tryCollectJsonLeaves(text, leaves)
  for (const [l] of text.matchAll(/"(?:[^"\\]|\\.)*"/g)) tryCollectJsonLeaves(`[${l}]`, leaves)
  for (const ln of text.split('\n'))
    whole = tryCollectJsonLeaves(ln, leaves.add(ln.trim())) && whole
  return whole
}
type HdrMode = 'bind' | 'exclude'
function collectHeaderTokens(
  headers: Readonly<Record<string, unknown>> | null | undefined,
  out: Set<string>,
  mode: HdrMode = 'bind',
): void {
  const ents = Object.entries(headers ?? {}),
    counts = new Map<string, number>()
  if (mode === 'bind')
    for (const [k] of ents) {
      const nk = lc(k)
      counts.set(nk, (counts.get(nk) ?? 0) + 1)
    }
  for (const [k, raw] of ents) {
    const nk = lc(k)
    if (
      SKIP_HDR_NAMES.has(nk) ||
      (mode === 'bind' && ((counts.get(nk) ?? 0) > 1 || typeof raw !== 'string'))
    )
      continue
    const vals =
      typeof raw === 'string'
        ? [raw]
        : mode === 'exclude' && Array.isArray(raw)
          ? raw.filter((x): x is string => typeof x === 'string')
          : []
    for (const v of vals) {
      const t = v.trim()
      if (!t) continue
      out.add(t)
      const m = /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t)
      if (m?.[1]) out.add(m[1].trim())
      if (t.includes('='))
        for (const p of t.split(';')) {
          const eq = p.indexOf('='),
            sv = eq > 0 ? p.slice(eq + 1).trim() : ''
          if (sv) out.add(sv)
        }
      if ((t.startsWith('/') || /^https?:\/\//i.test(t)) && (t.includes('?') || t.includes('#')))
        collectUrlParamTokens(t, out)
    }
  }
}
/** C60 SC custody (wire text first; `lost` exclude: ALL_DIGESTS); exclude adds literals+lines of unread/non-JSON text.
 *  n13: an exhausted body walk is `lost` (its unseen leaves can neither be excluded as echoes nor bound as a keep-set). */
type BodyRead = 'one' | 'repeated' | 'lost'
const ALL_DIGESTS: Set<string> = new (class extends Set<string> {
  override has(): boolean {
    return true
  }
})()
/** n13: an exhausted exclude-mode response vetoes every digest (`has`), yet iterating still yields the seen prefix. */
class VetoSuperset extends Set<string> {
  override has(): boolean {
    return true
  }
}
function collectRequestLeaves(entry: Ex, leaves: Set<string>, mode: HdrMode = 'bind'): BodyRead {
  const body = SC.stepBodyJson(entry.step),
    text = SC.stepBodyText(entry.step)
  let whole = body === SC.UNREAD_BODY || boundedLeaves(body, leaves).kind === 'ok'
  if (mode === 'exclude' && text !== null && (body === SC.UNREAD_BODY || body === text))
    whole = collectRawTextLeaves(text, leaves) && whole
  collectHeaderTokens(entry.step.requestHeaders, leaves, mode)
  const pq = entry.step.pathAndQuery ?? '',
    q = pq.indexOf('?')
  if (pq) {
    leaves.add(pq)
    if (entry.origin) leaves.add(`${entry.origin.trim().replace(/\/+$/, '')}${pq}`)
  }
  for (const seg of (q >= 0 ? pq.slice(0, q) : pq).split('/'))
    if (seg) {
      leaves.add(seg)
      try {
        const d = decodeURIComponent(seg)
        if (d !== seg) leaves.add(d)
      } catch {}
    }
  // Unreadable query: lost to echo exclusion (so liveness never proves it); bind mode keeps each segment's own reading.
  const qr = q >= 0 ? decodeUrlencodedPlane(pq.slice(q + 1), 'form') : null
  if (qr?.kind === 'unreadable' && mode === 'exclude') return 'lost'
  for (const [, v] of qr === null ? [] : qr.kind === 'pairs' ? qr.pairs : qr.segmentPairs)
    if (v) whole = tryCollectJsonLeaves(v, leaves.add(v)) && whole
  if (!whole) return 'lost'
  return body !== SC.UNREAD_BODY ? 'one' : text === null ? 'lost' : 'repeated'
}
/** n13: response digests over the registered bounded walk; `whole: false` means an unseen remainder. Only the C60
 *  first-appearance veto (`liveDigest`) reads an exhausted response as carrying every value; other callers keep the seen
 *  prefix and own their exhaustion handling (victim-setup: `victim_data_unproven`). */
function responseEntryDigests(
  entry: Ex,
  allowedEchoDigests: StrSet | undefined,
  mode: HdrMode,
): { digests: Set<string>; whole: boolean } {
  const digests = new Set<string>(),
    leaves = new Set<string>()
  for (const d of [...(entry.observedResponseDigests ?? []), ...(entry.step.secretMatches ?? [])])
    digests.add(d.toLowerCase())
  const ownReq = new Set<string>(),
    ownRead = collectRequestLeaves(entry, ownReq, 'exclude') !== 'lost' // lost: no echo is excluded
  let whole = boundedLeaves(entry.step.json, leaves).kind === 'ok'
  if (
    mode === 'exclude' &&
    typeof entry.step.body === 'string' &&
    entry.step.body.trim().length > 0 &&
    (entry.step.json === undefined || repeatsJsonKey(entry.step.body))
  )
    whole = collectRawTextLeaves(entry.step.body, leaves) && whole
  collectHeaderTokens(entry.step.responseHeaders, leaves, mode)
  for (const leaf of leaves)
    if (isBindingLeafToken(leaf)) {
      const dig = sha256Hex(leaf)
      if (mode === 'exclude' || (ownRead && !ownReq.has(leaf)) || allowedEchoDigests?.has(dig))
        digests.add(dig)
    }
  return { digests, whole }
}
export function collectEntryDigests(
  entry: Ex,
  side: 'response' | 'request',
  allowedEchoDigests?: StrSet,
  mode: HdrMode = 'bind',
): Set<string> {
  if (side === 'response') {
    const r = responseEntryDigests(entry, allowedEchoDigests, mode)
    return mode === 'exclude' && !r.whole ? new VetoSuperset(r.digests) : r.digests
  }
  const digests = new Set<string>(),
    leaves = new Set<string>()
  for (const d of entry.injectedRequestDigests ?? []) digests.add(d.toLowerCase())
  if (collectRequestLeaves(entry, leaves, mode) === 'lost' && mode === 'exclude') return ALL_DIGESTS
  for (const leaf of leaves) if (isBindingLeafToken(leaf)) digests.add(sha256Hex(leaf))
  return digests
}

export interface DagTopology {
  hopsById: Map<string, HopReceipt>
  topoOrder: string[]
  roots: string[]
  incomingByHop: Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>>
}
export function indexTranscript(tx: HostSignedTranscript) {
  const allPolls = tx.asyncPollRecords ?? [],
    entriesById = new Map((tx.entries ?? []).map(e => [e.exchangeId, e]))
  return {
    entriesById,
    after: transcriptHostAfter(entriesById.values()),
    oobById: new Map((tx.oobEvents ?? []).map(o => [o.id, o])),
    tracesById: new Map((tx.browserTraces ?? []).map(t => [t.id, t])),
    pollsById: new Map(allPolls.map(p => [p.id, p])),
    allPolls,
  }
}
export type IndexedTranscript = ReturnType<typeof indexTranscript>
export function validateDagTopology(receipt: CompositeProofReceipt) {
  const hops = new Map<string, HopReceipt>(),
    inDeg = new Map<string, number>(),
    out = new Map<string, string[]>()
  const rev = new Map<string, string[]>(),
    inc = new Map<string, Array<{ edgeIndex: number; edge: CausalEdgeBinding }>>()
  for (const h of receipt.hops) {
    if (hops.has(h.hopId)) return no(`Duplicate hopId "${h.hopId}".`)
    hops.set(h.hopId, h)
    inDeg.set(h.hopId, 0)
    out.set(h.hopId, [])
    rev.set(h.hopId, [])
    inc.set(h.hopId, [])
  }
  if (!hops.has(receipt.terminalImpact.terminalHopId))
    return no(`terminalHopId "${receipt.terminalImpact.terminalHopId}" not in hops.`)
  if (receipt.hops.length === 1 && receipt.causalEdges.length > 0)
    return no('A 1-hop receipt cannot declare causalEdges.')
  const seen = new Set<string>()
  for (let i = 0; i < receipt.causalEdges.length; i++) {
    const e = receipt.causalEdges[i]!,
      key = `${e.fromHopId}->${e.toHopId}:${e.kind}`
    if (!hops.has(e.fromHopId) || !hops.has(e.toHopId))
      return no(`Edge #${i} references unknown hop.`)
    if (e.fromHopId === e.toHopId) return no(`Edge #${i} forms a self-loop on "${e.fromHopId}".`)
    if (seen.has(key)) return no(`Duplicate causal edge "${key}".`)
    seen.add(key)
    out.get(e.fromHopId)!.push(e.toHopId)
    rev.get(e.toHopId)!.push(e.fromHopId)
    inDeg.set(e.toHopId, (inDeg.get(e.toHopId) ?? 0) + 1)
    inc.get(e.toHopId)!.push({ edgeIndex: i, edge: e })
  }
  const roots = receipt.hops.filter(h => inDeg.get(h.hopId) === 0).map(h => h.hopId),
    q = [...roots],
    rem = new Map(inDeg),
    topoOrder: string[] = []
  while (q.length > 0) {
    const id = q.shift()!
    topoOrder.push(id)
    for (const next of out.get(id) ?? []) {
      const d = (rem.get(next) ?? 0) - 1
      rem.set(next, d)
      if (d === 0) q.push(next)
    }
  }
  if (topoOrder.length !== receipt.hops.length) return no('Causal DAG contains a cycle.')
  const reaches = new Set([receipt.terminalImpact.terminalHopId]),
    rq = [receipt.terminalImpact.terminalHopId]
  while (rq.length > 0)
    for (const prev of rev.get(rq.shift()!) ?? [])
      if (!reaches.has(prev)) {
        reaches.add(prev)
        rq.push(prev)
      }
  const orphan = receipt.hops.find(h => !reaches.has(h.hopId))
  if (orphan) return no(`Hop "${orphan.hopId}" does not reach terminalHopId.`)
  const cites: Array<['exchangeIds' | 'oobEventIds' | 'browserTraceIds', string, Set<string>]> = [
    ['exchangeIds', 'Exchange', new Set()],
    ['oobEventIds', 'OOB event', new Set()],
    ['browserTraceIds', 'Browser trace', new Set()],
  ]
  for (const hop of receipt.hops)
    for (const [field, label, used] of cites) {
      for (const id of new Set(hop[field])) {
        if (used.has(id)) return no(`${label} "${id}" is cited by multiple hops.`)
        used.add(id)
      }
    }
  return { ...OK, dag: { hopsById: hops, topoOrder, roots, incomingByHop: inc } as DagTopology }
}
export function verifyCitations(
  receipt: CompositeProofReceipt,
  extraEdges: readonly { kind: string; ablationExchangeIds?: StrArr; pollRecordId?: string }[],
  idx: IndexedTranscript,
  signingKey?: string,
): StrOpt {
  const { entriesById, oobById, tracesById, pollsById } = idx,
    cited = new Set<string>()
  const chk = <T extends HostSignableRecord>(
    ids: StrArr,
    map: Map<string, T>,
    label: string,
  ): StrOpt => {
    for (const id of ids) {
      const rec = map.get(id)
      cited.add(id)
      if (!rec) return `Receipt cites ${label} "${id}" absent from host transcript.`
      if (signingKey && !verifyHostRecordSignature(rec, signingKey))
        return `Host signature verification failed for ${label} "${id}".`
    }
    return null
  }
  const chkProof = (pr: ProofReceipt | undefined, l: string): StrOpt =>
    !pr
      ? null
      : (chk(pr.exchangeIds, entriesById, `${l} exchange`) ??
        chk(pr.oobEventIds, oobById, `${l} OOB event`) ??
        chk(pr.browserTraceIds, tracesById, `${l} browser trace`))
  for (const h of receipt.hops) {
    const l = `hop "${h.hopId}"`
    const err =
      chk(h.exchangeIds, entriesById, `${l} exchange`) ??
      chk(h.oobEventIds, oobById, `${l} OOB event`) ??
      chk(h.browserTraceIds, tracesById, `${l} browser trace`) ??
      chkProof(h.proofReceipt, `${l} proofReceipt`)
    if (err) return err
  }
  for (const e of [...receipt.causalEdges, ...extraEdges]) {
    const err =
      e.kind === 'state_transition_binding' && e.ablationExchangeIds
        ? chk(e.ablationExchangeIds, entriesById, 'ablation exchange')
        : e.kind === 'async_pivot_binding' && e.pollRecordId
          ? chk([e.pollRecordId], pollsById, 'asyncPollRecord')
          : null
    if (err) return err
  }
  const ti = receipt.terminalImpact,
    tc = ti.textExportCorroborationExchangeIds ?? []
  return (
    chk(ti.preChainControlExchangeIds, entriesById, 'pre-chain control') ??
    chk(ti.postChainReadbackExchangeIds, entriesById, 'post-chain readback') ??
    (ti.terminalExchangeId
      ? chk([ti.terminalExchangeId], entriesById, 'terminal exchange')
      : null) ??
    (ti.modeAFailureExchangeId
      ? chk([ti.modeAFailureExchangeId], entriesById, 'Mode-A failure')
      : null) ??
    chkProof(ti.proofReceipt, 'terminal proofReceipt') ??
    corrobErr(tc, cited, entriesById) ??
    chk(tc, entriesById, 'text-export corroboration')
  )
}
export function deriveSignedTerminalOrigin(
  receipt: CompositeProofReceipt,
  entries:
    | readonly Pick<Ex, 'exchangeId' | 'origin' | 'step'>[]
    | ReadonlyMap<string, Pick<Ex, 'exchangeId' | 'origin' | 'step'>>,
): StrOpt {
  return resolveCompositeTerminalExchange(receipt, entries)?.origin?.trim() || null
}
/**
 * The first cited browser trace that executed (a host-verified sink) off `hopOrigin` (or with no parseable origin),
 * else `null`: every executing trace a browser hop cites must render on that hop's origin, never one same-origin trace
 * cited beside a foreign executing one. Unresolved ids carry no execution.
 */
export function offOriginExecutingTrace(
  ids: StrArr,
  tracesById: ReadonlyMap<string, HostBrowserTrace> | undefined,
  hopOrigin: string,
): HostBrowserTrace | null {
  for (const id of ids) {
    const t = tracesById?.get(id)
    if (t && (t.sinks?.length ?? 0) > 0 && (!hopOrigin || normOrigin(t.origin) !== hopOrigin))
      return t
  }
  return null
}
export function verifyHopTargetsAgainstExchanges(
  receipt: CompositeProofReceipt,
  entriesById: ReadonlyMap<string, Ex>,
  tracesById?: ReadonlyMap<string, HostBrowserTrace>,
  oobById?: ReadonlyMap<string, HostOobEvent>,
): { ok: true } | { ok: false; reason: string } {
  const matchesEntry = (h: HopReceipt, e: Ex): StrOpt => {
    const diff = (what: string, a: unknown, field: string, b: unknown) =>
      `${what} "${a}" disagrees with signed exchange "${e.exchangeId}" ${field} "${b}"`
    if (e.origin && (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(h.target.origin)))
      return diff('origin', h.target.origin, 'origin', e.origin)
    if (h.target.method && e.step.method.toUpperCase() !== h.target.method.toUpperCase())
      return diff('method', h.target.method, 'method', e.step.method)
    const exPaths = [e.step.pathAndQuery, e.step.route].filter((p): p is string =>
      Boolean(p && p.trim()),
    )
    return h.target.pathAndQuery &&
      exPaths.length > 0 &&
      !exPaths.some(p => matchesHopPath(h.target.pathAndQuery!, p))
      ? diff('route', h.target.pathAndQuery, 'path', exPaths[0])
      : null
  }
  const origDiff = (h: HopReceipt, kind: string, orig: unknown) =>
    no(
      `Hop "${h.hopId}" target origin "${h.target.origin}" disagrees with ${kind} origin "${orig}".`,
    )
  const checkAux = <T>(
    h: HopReceipt,
    ids: StrArr,
    map: ReadonlyMap<string, T> | undefined,
    origOf: (x: T) => StrMaybe,
    kind: string,
    hopOrig: string,
  ) => {
    if (!ids.length || !map) return null
    const recs = ids.map(id => map.get(id)).filter((x): x is T => Boolean(x && origOf(x)))
    return recs.length > 0 && !recs.some(x => normOrigin(origOf(x)) === hopOrig)
      ? origDiff(h, `cited ${kind}`, origOf(recs[0]!))
      : null
  }
  for (const h of receipt.hops) {
    const isTerm = h.hopId === receipt.terminalImpact.terminalHopId,
      hopOrigin = normOrigin(h.target.origin),
      ti = receipt.terminalImpact
    if (h.target.origin?.trim() && !hopOrigin)
      return no(`Hop "${h.hopId}" target origin "${h.target.origin}" is unparseable.`)
    if (h.exchangeIds.length > 0) {
      const allEx = h.exchangeIds.map(id => entriesById.get(id)).filter((e): e is Ex => Boolean(e))
      const expTerm =
        isTerm && ti.terminalExchangeId && h.exchangeIds.includes(ti.terminalExchangeId)
          ? entriesById.get(ti.terminalExchangeId)
          : undefined
      const execEx = allEx.filter(e => isExecArm(e, isTerm)),
        cands = expTerm ? [expTerm] : execEx.length > 0 ? execEx : allEx
      for (const e of cands)
        if (e.origin?.trim() && normOrigin(e.origin) !== hopOrigin)
          return origDiff(h, `signed exchange "${e.exchangeId}"`, e.origin)
      for (const c of allEx) {
        const isCtrl = isCtrlArm(c)
        const par =
          c.origin?.trim() && normOrigin(c.origin) !== hopOrigin
            ? evaluateOriginParity(c, {
                origin: h.target.origin,
                pathAndQuery: h.target.pathAndQuery ?? null,
              })
            : cands
                .filter(e => isCtrl || (e !== c && Boolean(e.origin?.trim() || c.origin?.trim())))
                .map(e => evaluateOriginParity(c, e))
                .find(r => !r.ok)
        if (par && !par.ok) {
          const role = isCtrl ? 'control ' : ''
          return no(
            `Hop "${h.hopId}" ${role}exchange "${c.exchangeId}" breaks control-vs-probe origin parity (${par.rejectedBy}): ${par.reason}`,
          )
        }
      }
      if (cands.length > 0 && !cands.some(e => matchesEntry(h, e) === null))
        return no(`Hop "${h.hopId}" target ${matchesEntry(h, cands[0]!)}.`)
      if (isTerm && !expTerm) {
        const termEx = [...allEx].reverse().find(e => e.step.arm === 'probe' && isSuccProbe(e)),
          err = termEx ? matchesEntry(h, termEx) : null
        if (err) return no(`Terminal hop "${h.hopId}" target ${err}.`)
      }
    } else {
      const offTrace = offOriginExecutingTrace(h.browserTraceIds, tracesById, hopOrigin)
      if (offTrace) return origDiff(h, 'executing browser trace', offTrace.origin)
      const auxErr =
        (h.browserTraceIds.length > 0
          ? checkAux(h, h.browserTraceIds, tracesById, t => t.origin, 'browser trace', hopOrigin)
          : null) ??
        (h.browserTraceIds.length === 0
          ? checkAux(h, h.oobEventIds, oobById, o => o.targetOrigin, 'OOB event', hopOrigin)
          : null)
      if (auxErr) return auxErr
    }
  }
  return OK
}
export function recordHopCapabilities(
  hop: HopReceipt,
  idx: IndexedTranscript,
  target: Set<string>,
  isTerm = false,
): void {
  for (const id of hop.exchangeIds) {
    const e = idx.entriesById.get(id)!
    if (isExecArm(e, isTerm)) for (const c of emittedCapsOf(e)) target.add(c)
  }
}

interface HopOutputEvent extends HO.ClockArm {
  sourceId: string
  timestampMs: number
  capabilities: Set<string>
  digests: Set<string>
}
export type EdgeBase = {
  edgeIndex: number
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
  fromEx?: StrArr
  toEx?: StrArr
}
const CAP_TAIL =
  ' or pass capability: { handle } so the host attests consumedCapabilities / cryptoAttestations.'
const EDGE_FIX_HINTS: Record<CausalEdgeKind, string> = {
  value_binding: 'Interpolate the sealed cap:... handle into the downstream request' + CAP_TAIL,
  derived_crypto_binding: `Derive via crypto.hmacSign/crypto.jwtSign and interpolate the signature or derived cap:... handle (${CAP_TAIL.slice(1, -1)}).`,
  state_transition_binding:
    'Pass entityId on both hops and cite a clean-session denied control (replayAttempt: "ablation_control") in ablationExchangeIds.',
  async_pivot_binding:
    'Pass matching correlationId on the trigger and downstream OOB/browser/async.awaitResult exchange in monotonic timestamp order.',
}
export const edgeFail = (
  { fromEx = [], toEx = [], ...pub }: EdgeBase,
  reason: string,
): VerifiedEdgeResult => ({
  ...pub,
  verified: false,
  reason:
    `Edge #${pub.edgeIndex} (${pub.kind} ${pub.fromHopId}->${pub.toHopId}, ` +
    `from=[${fromEx.join(',') || 'none'}] to=[${toEx.join(',') || 'none'}]): ${reason} Fix: ${EDGE_FIX_HINTS[pub.kind]}`,
})
export const edgeOk = (
  { fromEx: _f, toEx: _t, ...pub }: EdgeBase,
  reason: string,
  evidence?: AnyRec,
): VerifiedEdgeResult => ({ ...pub, verified: true, reason, ...(evidence ? { evidence } : {}) })
export function collectHopOutputs(
  hop: HopReceipt,
  idx: IndexedTranscript,
  allowedEchoDigests?: StrSet,
): HopOutputEvent[] {
  const out: HopOutputEvent[] = []
  const push = (
    sourceId: string,
    timestampMs: number,
    caps?: StrArr,
    digests = new Set<string>(),
    span = HO.hostInstantOf(timestampMs), // FIX-QA-282F178E4: an OOB delivery / trace is one instant
  ) => out.push({ sourceId, timestampMs, span, capabilities: new Set(caps ?? []), digests })
  for (const id of hop.exchangeIds) {
    const e = idx.entriesById.get(id)!
    if (isExecArm(e) && isFiniteTs(e.timestampMs))
      push(
        id,
        e.timestampMs,
        emittedCapsOf(e),
        collectEntryDigests(e, 'response', allowedEchoDigests),
        HO.clockSpanOf(e),
      )
  }
  for (const id of hop.oobEventIds) {
    const oob = idx.oobById.get(id)!
    if (!oob.delivered || !isFiniteTs(oob.receivedAtMs)) continue
    const digests = new Set((oob.observedValueDigests ?? []).map(d => d.toLowerCase()))
    if (oob.token) digests.add(sha256Hex(oob.token))
    push(id, oob.receivedAtMs, oob.emittedCapabilities, digests)
  }
  for (const id of hop.browserTraceIds) {
    const tr = idx.tracesById.get(id)!
    const digests = new Set((tr.observedValueDigests ?? []).map(d => d.toLowerCase()))
    if (isFiniteTs(tr.timestampMs)) push(id, tr.timestampMs, tr.emittedCapabilities, digests)
  }
  return out
}
function matchOrderedPair(
  outputs: readonly HopOutputEvent[],
  reqs: readonly Ex[],
  matchOut: (o: HopOutputEvent) => boolean,
  matchReq: (r: Ex, o: HopOutputEvent) => boolean | 'out_of_order',
) {
  let outOfOrder = false
  for (const o of outputs)
    if (matchOut(o))
      for (const r of reqs) {
        if (o.sourceId === r.exchangeId) continue
        const hit = matchReq(r, o)
        if (!hit) continue
        if (!isFiniteTs(r.timestampMs))
          return { ok: false as const, outOfOrder: false, missingTs: r.exchangeId }
        // FIX-QA-282F178E4: the source completed before the request was sent (host spans); a straddle
        // (sent first, still in flight) never binds. Untimed pairs keep the legacy host clock order.
        if (hit === true && HO.strictlyBeforeByHostOrder(o, HO.clockArmOf(r), HO.legacyClockBefore))
          return {
            ...OK,
            pair: { from: o.sourceId, to: r.exchangeId, tFrom: o.timestampMs, tTo: r.timestampMs },
          }
        outOfOrder = true
      }
  return { ok: false as const, outOfOrder }
}
/** Digest-only edge is causal iff first-emitted by its source AND host-injected/cap-consumed, or refused for the same credential,
 *  origin and method on the same request minus the value (other leaves and every target path segment kept: no swapped id).
 *  C82-W2K: the refused decoy must strictly precede the target in host order: a decoy refused after the target spent a
 *  one-time value is denied by consumed state, not by the missing value, so it never ablates the edge. */
function liveDigest(
  d: string,
  p: { from: string; to: string; tFrom: number },
  outs: readonly HopOutputEvent[],
  idx: IndexedTranscript,
  ci: CapOriginIndex,
) {
  const t = idx.entriesById.get(p.to)!,
    src = idx.entriesById.get(p.from),
    srcArm = src ? { e: src, ...HO.clockArmOf(src) } : null,
    tArm = { e: t, ...HO.clockArmOf(t) },
    all = [...idx.entriesById.values()],
    rq = (e: Ex) => collectEntryDigests(e, 'request', undefined, 'exclude').has(d), // C60: veto superset
    rs = (e: Ex, r = responseEntryDigests(e, undefined, 'exclude')) => !r.whole || r.digests.has(d), // n13
    beforeByHost = (a: { e: Ex } & HO.ClockArm, b: { e: Ex } & HO.ClockArm) =>
      HO.strictlyBeforeByHostOrder(
        a,
        b,
        (x, y) => idx.after(y.e, x.e) && HO.legacyClockBefore(x, y),
      ),
    afterSrc = (e: Ex): boolean =>
      srcArm
        ? beforeByHost(srcArm, { e, ...HO.clockArmOf(e) })
        : isFiniteTs(e.timestampMs) &&
          e.timestampMs > p.tFrom &&
          HO.strictlyBeforeByHostOrder(
            { span: HO.hostInstantOf(p.tFrom), timestampMs: p.tFrom },
            HO.clockArmOf(e),
            HO.legacyClockBefore,
          )
  const caps = outs.find(o => o.sourceId === p.from)?.capabilities
  const lv = (e: Ex, s = new Set<string>()) =>
    collectRequestLeaves(e, s, 'exclude') === 'one' ? s : null
  const tLv = lv(t),
    tl = [...(tLv ?? [])],
    vs = tl.filter(l => sha256Hex(l) === d),
    sg = new Set((t.step.pathAndQuery ?? '').split('?')[0]!.split('/'))
  const keep = tl.filter(l => !vs.some(v => l.includes(v) || (v.includes(l) && !sg.has(l))))
  return (
    !all.some(e => e.exchangeId !== p.from && !afterSrc(e) && (rq(e) || rs(e))) &&
    (Boolean(
      t.injectedRequestDigests?.some(x => lc(x) === d) ||
      t.consumedCapabilities?.some(c => caps?.has(c)),
    ) ||
      all.some(
        e =>
          isCtrlArm(e) &&
          !rq(e) &&
          beforeByHost({ e, ...HO.clockArmOf(e) }, tArm) &&
          sameCredIdentity(e, t, ci) &&
          e.step.method === t.step.method &&
          e.origin === t.origin &&
          outcomeIsAblationDenial(foldStatus(e.step.status)) &&
          (s => tLv !== null && s !== null && keep.every(l => s.has(l)))(lv(e)),
      ))
  )
}
export function verifyValueBinding(
  base: EdgeBase,
  edge: Extract<CausalEdgeBinding, { kind: 'value_binding' }>,
  fromHop: HopReceipt,
  toHop: HopReceipt,
  idx: IndexedTranscript,
  ci: CapOriginIndex,
  dagMintedDigests: StrSet,
  isTermTo: boolean,
): VerifiedEdgeResult {
  const allOut = collectHopOutputs(fromHop, idx, dagMintedDigests)
  const sealRec =
    edge.sourceExchangeId && edge.capabilityHandle
      ? idx.entriesById.get(edge.sourceExchangeId)
      : undefined
  const directOut = edge.sourceExchangeId
    ? allOut.filter(o => o.sourceId === edge.sourceExchangeId)
    : allOut
  const outputs =
    directOut.length > 0
      ? directOut
      : sealRec?.evidenceRole === 'host_capability_op' &&
          sealRec.emittedCapabilities?.includes(edge.capabilityHandle!)
        ? allOut.filter(o => o.capabilities.has(edge.capabilityHandle!))
        : directOut
  const reqs = edgeTargetEntries(toHop, idx.entriesById, isTermTo, edge.targetExchangeId)
  if (outputs.length === 0)
    return edgeFail(base, `fromHop "${fromHop.hopId}" has no timestamped host outputs.`)
  if (reqs.length === 0)
    return edgeFail(base, `toHop "${toHop.hopId}" has no host exchange records.`)
  const bindErr = (m: { outOfOrder: boolean; missingTs?: string }, what: string, miss: string) =>
    edgeFail(
      base,
      m.missingTs
        ? `toHop "${m.missingTs}" missing timestampMs.`
        : m.outOfOrder
          ? `value_binding ${what} violated monotonic ordering (t_i > t_j).`
          : miss,
    )
  const ev: AnyRec = {}
  if (edge.capabilityHandle) {
    const cap = edge.capabilityHandle
    const matchCap = (r: Ex, o: HopOutputEvent): boolean | 'out_of_order' => {
      if ((r.consumedCapabilities?.includes(cap) ?? false) || r.actorPersona === cap) return true
      const atts = (r.cryptoAttestations ?? []).filter(
        a =>
          (a.derivedFromCapabilityId === cap || a.derivedCapabilityId === cap) &&
          SHA256_RE.test(a.artifactDigest.toLowerCase()) &&
          isFiniteTs(a.timestampMs),
      )
      return atts.length === 0
        ? false
        : atts.some(a => HO.instantBetweenSpans(o, a.timestampMs, HO.clockArmOf(r)))
          ? true
          : 'out_of_order'
    }
    const m = matchOrderedPair(outputs, reqs, o => o.capabilities.has(cap), matchCap)
    if (!m.ok) return bindErr(m, `handle "${cap}"`, `value_binding handle "${cap}" not matched.`)
    ev.capabilityHandle = cap
    ev.handlePair = m.pair
  }
  if (edge.valueDigest) {
    const dig = edge.valueDigest.toLowerCase(),
      m = matchOrderedPair(
        outputs,
        reqs,
        o => o.digests.has(dig),
        r => collectEntryDigests(r, 'request').has(dig),
      )
    if (!m.ok) return bindErr(m, 'digest', 'value_binding sha256 digest not matched.')
    ev.valueDigest = dig
    ev.digestPair = m.pair
    if (!edge.capabilityHandle && !liveDigest(dig, m.pair, outputs, idx, ci))
      ev.bindingMode = 'decorative'
  }
  return edgeOk(base, 'Host-signed value_binding verified with monotonic timestamps.', ev)
}
export function hasBoundToHopPollRecord(
  poll: HostAsyncPollRecord,
  toHop: HopReceipt,
  cid: string,
  idx: IndexedTranscript,
  isTermTo: boolean,
  notBeforeMs: number,
): boolean {
  const pollDigests = new Set((poll.observedValueDigests ?? []).map(d => d.toLowerCase()))
  for (const id of toHop.exchangeIds) {
    const e = idx.entriesById.get(id)
    if (
      !e ||
      !isExecArm(e, isTermTo) ||
      !is2xx(e.step.status) ||
      !isFiniteTs(e.timestampMs) ||
      e.timestampMs < notBeforeMs
    )
      continue
    if (
      entryMatchesCorrelation(e, cid) ||
      (pollDigests.size > 0 &&
        [...collectEntryDigests(e, 'response')].some(d => pollDigests.has(d)))
    )
      return true
  }
  return (
    toHop.oobEventIds.some(id => {
      const o = idx.oobById.get(id)
      return validPivotOob(o, cid) && o.receivedAtMs >= notBeforeMs
    }) ||
    toHop.browserTraceIds.some(id => {
      const t = idx.tracesById.get(id)
      return validPivotTrace(t, cid) && t.timestampMs >= notBeforeMs
    })
  )
}
