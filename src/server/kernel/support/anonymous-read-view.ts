/**
 * What an anonymous read of a private object is judged on (pure, sync; split out of the retired `tenancy_canary` read
 * kernel verbatim): the probe's data view beside an error member, the owner canary's own custody (minted before any
 * send, echoed by no other request), and the shape of a listing that names no object.
 */
import { dataBesideError } from '../../protocol/operation-ir.ts'
import { gqlPartialSurvivingData } from '../fact-graph/builder.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import {
  hasReflectionInRequest,
  hasSubstantiveJson,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { objectBoundCanary, responseLeaf } from './canary-object-custody.ts'
import {
  isCanonicalUnfilteredReadSingle,
  placedBefore,
  sealFacts,
  servedMayHold,
} from './tenancy-verdict.ts'
import { formattedPreBirthVeto } from './formatted-canary-custody.ts'
import { buildOracleFactGraph } from './shared-authz-bedrock.ts'
import { sealedResponseJsonReadings } from './principal-planes.ts'
import { ambiguousTarget } from './tenancy-visibility-helpers.ts'
import { sealedRequestBody } from './tenancy-wire-primitives.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from './tenancy-types.ts'
import { statusAdmitsOk } from './typed-outcome.ts'

/**
 * Each `[member, value]` pair under `node` whose string value carries `canary` (an array entry reads under the array's
 * own member; a value under no member names none).
 */
function canaryMembers(
  node: unknown,
  canary: string,
  member: string | null = null,
  d = 0,
): string[] {
  if (typeof node === 'string')
    return member !== null && node.includes(canary) ? [JSON.stringify([member, node])] : []
  if (d > 8 || typeof node !== 'object' || node === null) return []
  const listed = Array.isArray(node)
  return Object.entries(node).flatMap(([k, v]) =>
    canaryMembers(v, canary, listed ? member : k, d + 1),
  )
}

/**
 * The exact position (member names and list indexes from the root) of each string under `node` that is the canary itself.
 * Iterative and total: a slot skipped at some depth would weaken the every-slot check.
 */
function canarySlots(node: unknown, canary: string): string[] {
  const slots: string[] = []
  const work: (readonly [unknown, readonly string[]])[] = [[node, []]]
  for (let w = work.pop(); w; w = work.pop()) {
    const [value, path] = w
    if (value === canary) slots.push(JSON.stringify(path))
    else if (typeof value === 'object' && value !== null)
      for (const [k, v] of Object.entries(value)) work.push([v, [...path, k]])
  }
  return slots
}

/**
 * The probe's data `view` serves a member the owner's admitted (`ok`) anchor was served. An owner reply with an error
 * member at any depth may hold refusal prose of its own, so only a field whose whole value is the canary counts there,
 * never a sentence: a top-level data member, or nested fields when the view serves every canary slot the owner was
 * served (a refusal that repeats one failed sub-entry misses the owner's record itself).
 */
function servesAnchorMember(
  view: unknown,
  anchor: FactExchange,
  anchorJson: unknown,
  canary: string,
): boolean {
  const served = canaryMembers(view, canary)
  const beside = dataBesideError(anchorJson)
  if (beside === undefined) {
    const owned = isSubstantiveSuccess(anchor) ? canaryMembers(anchorJson, canary) : []
    return owned.some(m => served.includes(m))
  }
  if (!statusAdmitsOk(anchor.status, 'credit') || anchor.isMasked || anchor.isJobStub) return false
  if (typeof beside !== 'object' || beside === null) return false
  const topLevel = Array.isArray(beside) ? [] : Object.entries(beside)
  if (topLevel.some(([k, v]) => v === canary && served.includes(JSON.stringify([k, v]))))
    return true
  const slots = canarySlots(beside, canary)
  const viewSlots = canarySlots(view, canary)
  return slots.length > 0 && slots.every(slot => viewSlots.includes(slot))
}

/** Every sealed reading of `f`'s response JSON (credit polarity: a cut body has none, so it credits nothing). */
const wholeReadings = (f: FactExchange): readonly unknown[] => {
  const sealed = sealedResponseJsonReadings(f)
  return sealed.kind === 'read' ? sealed.readings : []
}
/** `view` of every reading of `f` (a repeated JSON key has two), or `null` unless each one has a view. */
const viewInEvery = (f: FactExchange, view: (json: unknown) => unknown): unknown => {
  const views = wholeReadings(f).map(view)
  return views.every(v => v !== null) ? (views.at(-1) ?? null) : null
}

/**
 * WCC-05: the data view of a whole REST `2xx` read that serves the owner canary beside an error member, else `null`.
 * The view drops error objects and envelope prose, but refusal prose may sit under any member name, so the view credits
 * only a member that repeats, name and exact value, one the owner's anchor sent or was cleanly served: a sentence that
 * names the canary is no record.
 */
function restDataBesideError(f: FactExchange, anchor: FactExchange, canary: string): unknown {
  if (f.transport !== 'rest' || f.isMasked || f.isJobStub || isSubstantiveSuccess(f)) return null
  if (!statusAdmitsOk(f.status, 'credit')) return null
  const sent = canaryMembers(anchor.args, canary)
  const owned = wholeReadings(anchor)
  return viewInEvery(f, json => {
    const view = dataBesideError(json)
    if (!hasSubstantiveJson(view)) return null
    const repeatsSent = canaryMembers(view, canary).some(m => sent.includes(m))
    const repeatsServed =
      owned.length > 0 && owned.every(o => servesAnchorMember(view, anchor, o, canary))
    return repeatsSent || repeatsServed ? view : null
  })
}

/**
 * WCC-06: the surviving roots of a whole GraphQL `2xx` reply whose every error carries a `path`, else `null`. An `error`
 * outcome (short batch, oversized or unreadable reply) has no trusted slot-to-reply binding, so it never credits. Error
 * subtrees nested in `data` are dropped like on a clean reply.
 */
function gqlDataBesideError(f: FactExchange): unknown {
  if (f.transport !== 'graphql' || f.isMasked || f.isJobStub) return null
  if (!statusAdmitsOk(f.status, 'credit') || f.semanticOutcome === 'error') return null
  if (!f.hasTypedDenialError && f.semanticOutcome === 'ok') return null
  return viewInEvery(f, json => {
    const view = stripErrorSubtrees(gqlPartialSurvivingData(json, 'probe'))
    return hasSubstantiveJson(view) ? view : null
  })
}

/** The data the probe was served beside an error member (`null`: none, so only a clean reply credits). */
export const dataServedBesideError = (
  probe: FactExchange,
  anchor: FactExchange,
  canary: string,
): unknown => gqlDataBesideError(probe) ?? restDataBesideError(probe, anchor, canary)

/** The first transcript / control / anon exchange outside `skip` whose request reflects the owner canary. */
export function provenanceTaint(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  skip: readonly string[],
): string | null {
  const canary = input.victimCanary
  for (const ex of [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
  ]) {
    const ek = oracleFactId(ex)
    if (skip.includes(ek)) continue
    const ef = graph.exchangesById.get(ek)
    if (
      ef &&
      (graph.reflectedCanaries.get(ek)?.includes(canary) || hasReflectionInRequest(ef, canary))
    )
      return ex.exchangeId
  }
  return null
}

/** CFVC pre-birth custody of a formatted-draw mint (`formattedPreBirthVeto`), read through one sealed view of the proof. */
export function seenBeforeFirstSend(input: TenancyCanaryInput, m: HostCanaryMintRecord): boolean {
  return formattedPreBirthVeto(input, m, oracleFactId, proof => {
    const g = buildOracleFactGraph(proof),
      v = sealFacts([...g.exchangesById.values()])
    const f = (x: TenancyCanaryExchange) => g.exchangesById.get(oracleFactId(x))!
    const body = (x: TenancyCanaryExchange) => v && sealedRequestBody(v, f(x))
    return {
      requestPlanes: x => (body(x) ? [f(x).pathAndQuery, body(x)!.text] : null),
      mayServe: x => servedMayHold(x, m.canary),
      responseHeaderValues: x => Object.values(x.responseHeaders ?? {}),
      surelyBefore: (a, b) => placedBefore(v, f(a), f(b)),
    }
  })
}

/**
 * BH4-03: the probe is a canonical unfiltered listing that names no object, and the canary sits in the owner's own
 * record of it. It proves its listing shape itself; only a named tenant's denial of the identical listing credits it.
 */
export function isUnaddressedListing(
  probe: TenancyCanaryExchange,
  pf: FactExchange,
  victimId: string,
  canary: string,
  partial: unknown,
): boolean {
  const last = pf.pathTemplate.split(/[?#]/, 1)[0]!.split('/').filter(Boolean).pop() ?? ''
  if (/[:{[*]/.test(last[0] ?? '') || /[;#%]/.test(probe.path) || ambiguousTarget(probe.path))
    return false
  if (
    [probe.path, pf.pathAndQuery].some(s => s.includes(victimId)) ||
    !isCanonicalUnfilteredReadSingle(probe, pf, [victimId, canary])
  )
    return false
  return objectBoundCanary(partial ?? stripErrorSubtrees(responseLeaf(pf)), victimId, canary)
}
