import * as JW from '../support/bounded-json-walk.ts'
import {
  insideWindow as inside,
  orderDomains,
  orderedApart as apart,
  stepBodyJson,
  stepBodyText,
  UNREAD_BODY as UNREAD,
  type StepBody,
} from './impact-step-custody.ts'
import {
  foldStatus,
  outcomeIsMalformedRefusal,
  outcomeIsRefusalControl,
} from '../support/typed-outcome.ts'
import { statusRefusesWrite } from '../../protocol/wire-outcome.ts'
import { wireHeaderValues } from '../wire-leaves.ts'
import { flattenJson } from '../../proof-kernel/reflection.ts'
import { impactHostOrder, probeRecord } from './readback-record-binding.ts'
import {
  citedHostOrder,
  normalizedReadTarget,
  pathAddressesResource,
  readsCreatedObject,
  sameImpactPrincipal,
  sameReadbackNegotiation,
  sameImpactTarget,
  sameReadTarget,
} from './impact-step-binding.ts'
import type {
  BooleanDifferentialRound,
  HostBooleanPairBinding,
} from '../../proof-kernel/boolean-differential.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import {
  isProtectedField,
  stepMayMutate,
  stepMutatesState,
  normalizeFieldLeaf,
  sameRoute,
  isSuccess,
  type BusinessInvariantBound,
  actorTenants,
  roleRank,
  actorsShareTenant,
} from './oracle-invariants-1.ts'
import {
  rootOwnId,
  type Pair,
  OWN_ID_KEYS,
  scalarObj,
  type CitedWindowCompletenessResult,
  type RepeatedTransitionCandidate,
  isBogusIdSelectivity404,
  isUnprovenEntityControl,
  isObjectScopedRequest,
  NON_OBJECT_SEGMENT_RE,
  ROUTE_PREFIX_OR_VERSION_RE,
} from './oracle-invariants-2.ts'

/**
 * Evidence models for the injection family. A status change alone is never evidence; these are the
 * only confirmation signals the shared oracle accepts for SQL/NoSQL/template/command/XXE/traversal.
 */
export interface InjectionEvidence {
  /** Construct family the proof claims. */
  family?: InjectionFamily
  /** Injected parameter name (required for the paired boolean-differential arm). */
  param?: string
  /** Paired control/probe rounds (>=2) with a stable structural delta. */
  rounds?: readonly BooleanDifferentialRound[]
  /** Optional host-minted boolean pair binding (`R4-C-1`). */
  hostPair?: HostBooleanPairBinding | null
  /** Narrow status-only boolean exception (`403`/`404` contradiction on equal-length same-skeleton predicate; `R4-C-1`/`C71-W2-M3`). */
  statusBoolean?: {
    benign: ImpactStep
    tautology: ImpactStep
    contradiction: ImpactStep
    param?: string | null
    swappedRound?: {
      benign: ImpactStep
      tautology: ImpactStep
      contradiction: ImpactStep
      param?: string | null
      hostPair?: HostBooleanPairBinding | null
    } | null
    hostPair?: HostBooleanPairBinding | null
  }
}

/** True when a same-URL POST grew or rotated an array of object rows (collection create, incl. parent-scoped / multi-array). */
function collectionPostAddedRow(probe: ImpactStep, bJson: unknown, aJson: unknown): boolean {
  const [bRoot, aRoot, pRoot] = [rootOwnId(bJson), rootOwnId(aJson), rootOwnId(probe.json)]
  const lastSeg = normalizedReadTarget(probe).split('?')[0]!.split('/').at(-1) ?? ''
  if (
    bRoot !== null &&
    bRoot === aRoot &&
    (pRoot === bRoot || (lastSeg !== '' && pathAddressesResource(`/${lastSeg}`, bRoot)))
  )
    return false
  const objRows = (x: unknown): object[] =>
    Array.isArray(x)
      ? x.filter((el): el is object => !!el && typeof el === 'object' && !Array.isArray(el))
      : []
  const probeIds = resourceIdsInJson(probe.json)
  let nodes = 0
  const walk = (b: unknown, a: unknown, depth: number): boolean => {
    if (!a || typeof a !== 'object') return false
    if (depth >= JW.KERNEL_JSON_WALK_MAX_DEPTH || ++nodes > JW.KERNEL_JSON_WALK_MAX_NODES)
      return true
    if (Array.isArray(a)) {
      const aRows = objRows(a)
      if (aRows.length === 0) return false
      const bRows = objRows(b)
      if (aRows.length > bRows.length) return true
      const [bIds, aIds] = [resourceIdsInJson(bRows), resourceIdsInJson(aRows)]
      return [...probeIds, ...aIds].some(id => aIds.has(id) && !bIds.has(id))
    }
    const bObj =
      b && typeof b === 'object' && !Array.isArray(b) ? (b as Record<string, unknown>) : null
    for (const [k, child] of Object.entries(a as Record<string, unknown>))
      if (walk(bObj?.[k], child, depth + 1)) return true
    return false
  }
  return walk(bJson, aJson, 0)
}

/** QA-A0D3863D2: reader-bound readback-pair primitive (one reader, one object; `fresh` marks create readbacks with no baseline). */
export function matchReaderBoundReadbackPair(
  steps: readonly ImpactStep[],
  probe: ImpactStep,
  readerPrincipal: ImpactStep,
  before: ImpactStep,
  after: ImpactStep,
): { readonly fresh: boolean } | null {
  if (![before, after].every(r => sameImpactPrincipal(r, readerPrincipal))) return null
  if (!sameReadbackNegotiation(before, after)) return null // W2: a drifted Accept reads another representation
  const sameTarget = sameImpactTarget(before, after)
  if (!sameTarget && !readsCreatedObject(steps, probe, after, resourceIdsInJson)) return null
  const rec = probeRecord(steps, probe, after)
  const freshCollectionRow =
    sameTarget &&
    probe.method.toUpperCase() === 'POST' &&
    stepMayMutate(probe) && // R3-05: `fresh` only refuses a baseline, so an `unknown` POST may have added the row
    sameReadTarget(after, probe) &&
    collectionPostAddedRow(probe, before.json, after.json)
  return { fresh: !sameTarget || Boolean(rec?.fresh) || freshCollectionRow }
}

/** BH40: a control binds the claim object on its exact target, or by serving its id (item read + 1 action, parent list). */
export function controlTargetsClaimObject(control: ImpactStep, target: ImpactStep): boolean {
  if (sameReadTarget(control, target)) return true
  const segs = (st: ImpactStep) => normalizedReadTarget(st).split('?')[0]!.split('/'),
    [cs, ts, ids] = [segs(control), segs(target), resourceIdsInJson(control.json)]
  if (cs.length < 3 || cs.some((seg, i) => seg !== ts[i])) return false
  const below = ts.length - cs.length
  return (below <= 1 && ids.has(cs.at(-1)!)) || (below === 1 && ids.has(ts.at(-1)!))
}

export const createdOwnIds = (v: unknown, d = 0): Pair[] => {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return []
  const r = v as Record<string, unknown>
  const h = OWN_ID_KEYS.flatMap((k): Pair[] =>
    typeof r[k] === 'string' || typeof r[k] === 'number' ? [[k, String(r[k]).trim()]] : [],
  )
  const rec = resourceIdsInJson(scalarObj(r)).size > 0 || Object.keys(r).some(isProtectedField)
  if (h.length || d >= 2 || rec) return h
  const k = Object.values(r).flatMap(c => (a => (a.length ? [a] : []))(createdOwnIds(c, d + 1)))
  return k.length === 1 ? k[0]! : []
}

export interface RepeatedTransitionControlResult {
  satisfied: boolean
  kind: 'boundary' | 'refusal_control' | 'bound_crossed' | 'oracle_declared' | 'none'
  reason: string
  refusalControlId: string | null
  crossedBoundField: string | null
}

/** C60: byte-identical wire bodies (a body lost to a lossy record is no one's twin). */
function sameRequestBody(a: ImpactStep, b: ImpactStep): boolean {
  const ta = stepBodyText(a)
  return ta !== null && ta === stepBodyText(b)
}

export function sameMutatingRequest(a: ImpactStep, b: ImpactStep): boolean {
  if (!stepMutatesState(a) || !stepMutatesState(b)) return false
  if ((a.method ?? '').toUpperCase() !== (b.method ?? '').toUpperCase()) return false
  // BH47: one redemption each by two principals is two single uses, never a repeated transition.
  if ((a.route ?? '') === '' || a.route !== b.route || !sameImpactPrincipal(a, b)) return false
  if (
    a.pathAndQuery !== undefined &&
    b.pathAndQuery !== undefined &&
    a.pathAndQuery !== b.pathAndQuery
  )
    return false
  return sameRequestBody(a, b)
}

const RESOURCE_ID_KEY_RE =
  /^(?:id|_id|uuid|(?:job|order|item|resource|record|entity|invoice|task)_id)$/i

export function resourceIdsInJson(value: unknown): Set<string> {
  const ids = new Set<string>()
  if (value === undefined || value === null) return ids
  for (const [path, raw] of flattenJson(value)) {
    const key = path.split('.').pop() ?? ''
    const id = raw.trim()
    if (RESOURCE_ID_KEY_RE.test(key) && id.length > 0 && id.length <= 128) ids.add(id)
  }
  return ids
}

export function collectRequestWrittenFields(step: StepBody): {
  fields: Set<string>
  valuesByPath: Map<string, string>
  valuesByLeaf: Map<string, string>
} {
  const fields = new Set<string>()
  const valuesByPath = new Map<string, string>()
  const valuesByLeaf = new Map<string, string>()
  const json = stepBodyJson(step)
  if (json !== null && typeof json === 'object') {
    for (const [path, val] of flattenJson(json)) {
      const leaf = normalizeFieldLeaf(path)
      fields.add(path)
      if (leaf) fields.add(leaf)
      valuesByPath.set(path, val)
      if (leaf) valuesByLeaf.set(leaf, val)
    }
  } else if (typeof json === 'string' && json.includes('=') && !json.trim().startsWith('<')) {
    try {
      for (const [k, v] of new URLSearchParams(json.trim())) {
        const leaf = normalizeFieldLeaf(k)
        fields.add(k)
        if (leaf) fields.add(leaf)
        valuesByPath.set(k, v)
        if (leaf) valuesByLeaf.set(leaf, v)
      }
    } catch {
      /* ignore non-form body */
    }
  }
  return { fields, valuesByPath, valuesByLeaf }
}

export function parseFiniteNumber(value: string | undefined): number | null {
  if (value === undefined) return null
  const trimmed = value.trim()
  if (!trimmed || !/^-?\d+(?:\.\d+)?$/.test(trimmed)) return null
  const n = Number(trimmed)
  return Number.isFinite(n) ? n : null
}

export function arrayParentPath(path: string): string | null {
  const idx = path.lastIndexOf('[')
  if (idx < 0 || !/\[\d+\]/.test(path.slice(idx))) return null
  return path.slice(0, idx)
}

function stepIntervalOf(
  s: Pick<ImpactStep, 'startedAt' | 'endedAt' | 'durationMs'>,
): { start: number; end: number } | null {
  if (typeof s.startedAt !== 'number' || !Number.isFinite(s.startedAt)) return null
  const end =
    typeof s.endedAt === 'number' && Number.isFinite(s.endedAt)
      ? Math.max(s.startedAt, s.endedAt)
      : s.startedAt +
        Math.max(
          0,
          typeof s.durationMs === 'number' && Number.isFinite(s.durationMs) ? s.durationMs : 0,
        )
  return { start: s.startedAt, end }
}

/** Cited-window completeness (`R4-C-4`/`R3-05`): reject uncited mutating exchanges overlapping `[startSeq, endSeq]` or `[windowStartMs, windowEndMs]`. */
export function checkCitedWindowCompleteness(input: {
  citedSteps: readonly ImpactStep[]
  allTranscriptSteps?: readonly ImpactStep[] | null
  anchorSteps?: readonly ImpactStep[]
}): CitedWindowCompletenessResult {
  const transcript = input.allTranscriptSteps
  if (!transcript || transcript.length === 0) return { complete: true, uncitedMutatingIds: [] }
  const anchors = input.anchorSteps?.length ? input.anchorSteps : input.citedSteps
  const domains = orderDomains(transcript, [...input.citedSteps, ...anchors]),
    citedIds = new Set(input.citedSteps.map(s => s.id))
  // C60-S10 (n4): an anchor with neither host order nor host interval leaves the window unknown (no write is exempt).
  const unplaced =
    new Set(anchors.map(s => s.id)).size > 1 &&
    anchors.some(s => !domains[0]!.placed(s) && stepIntervalOf(s) === null)
  // A domain windows the anchors when two of them are host-ordered (the window spans the earliest to the latest).
  const seqWins = domains.filter(d =>
    anchors.some(a => anchors.some(b => d.rel(a, b) === 'before')),
  )
  const ivs = anchors.flatMap(s => stepIntervalOf(s) ?? [])
  const wStart = ivs.length ? Math.min(...ivs.map(x => x.start)) : null,
    wEnd = ivs.length ? Math.max(...ivs.map(x => x.end)) : null
  const hasTime = wStart !== null && wEnd !== null
  if (!seqWins.length && !hasTime && !unplaced) return { complete: true, uncitedMutatingIds: [] }
  const uncitedMutatingIds: string[] = []
  for (const entry of transcript) {
    if (
      citedIds.has(entry.id) ||
      // c60-dcb4c49ebf: veto polarity: only a provable read leaves the window (an `unknown` effect may write).
      (!stepMayMutate(entry) && (entry.method ?? '').toUpperCase() !== 'BROWSER')
    )
      continue
    const iv = stepIntervalOf(entry)
    const inSeq = seqWins.some(d => inside(d, entry, anchors, anchors))
    const inTime = hasTime && iv !== null && iv.start <= wEnd! && iv.end >= wStart!
    if (inSeq || inTime || unplaced || (!hasTime && iv?.end === Number.MAX_SAFE_INTEGER))
      uncitedMutatingIds.push(entry.id)
  }
  return { complete: uncitedMutatingIds.length === 0, uncitedMutatingIds }
}

type OwnProbes = { readonly probes: readonly ImpactStep[]; readonly twinOf: typeof sameRoute }
/** BH73: window-confounder check for single-step/repeated paths; non-own mutating/browser step inside `[before..after]` confounds unless `twinOf`. */
export function citedWriteConfounds(
  steps: readonly ImpactStep[],
  own: OwnProbes,
  before: ImpactStep,
  after: ImpactStep,
  transcript?: readonly ImpactStep[] | null,
): boolean {
  const domains = orderDomains(transcript, steps),
    d0 = domains[0]!
  // C78-W3E: an unplaced arm falls back to the chain order (host order under citation agreement), never citation alone:
  // a step it does not place outside the window (a concurrent one too) lies inside it.
  const order = citedHostOrder(steps, impactHostOrder({ steps, allTranscriptSteps: transcript })),
    mayLieInside = (s: ImpactStep) =>
      s !== before && s !== after && order(s, before) !== 'before' && order(after, s) !== 'before'
  const [bIv, aIv] = [stepIntervalOf(before), stepIntervalOf(after)]
  return (
    before !== after &&
    steps.includes(before) &&
    steps.includes(after) &&
    steps.some(s => {
      const br = (s.method ?? '').toUpperCase() === 'BROWSER'
      // QA-1FCB55C19 n7: only a settled 4xx refusal is no write; a 3xx (PRG) / 408 / 499 / 5xx / 1xx may have committed.
      if (
        own.probes.includes(s) ||
        (!stepMayMutate(s) && !br) || // c60-dcb4c49ebf: an `unknown` effect may confound
        (statusRefusesWrite(s.status) && !br)
      )
        return false
      const sIv = stepIntervalOf(s)
      const inSeq = domains.some(d => inside(d, s, [before], [after]))
      const inTime = Boolean(bIv && aIv && sIv && sIv.start <= aIv.end && sIv.end >= bIv.start)
      const inWin = inSeq || inTime || (![before, after, s].every(d0.placed) && mayLieInside(s))
      const twin = own.probes.some(p => {
        const pIv = stepIntervalOf(p)
        const disjoint =
          sIv && pIv
            ? sIv.end < pIv.start || sIv.start > pIv.end
            : domains.some(d => apart(d, s, p))
        return own.twinOf(s, p) && s.arm !== 'setup' && !disjoint
      })
      return inWin && !twin
    })
  )
}

export function arrayLengthForParent(
  flat: ReadonlyMap<string, string>,
  parentPath: string,
): number {
  const indices = new Set<number>()
  const prefix = `${parentPath}[`
  for (const key of flat.keys()) {
    if (!key.startsWith(prefix)) continue
    const closeIdx = key.indexOf(']', prefix.length)
    if (closeIdx < 0) continue
    const idx = Number(key.slice(prefix.length, closeIdx))
    if (Number.isInteger(idx) && idx >= 0) indices.add(idx)
  }
  return indices.size
}

function boundMatchesFieldPath(boundField: string, path: string): boolean {
  const trimmed = boundField.trim()
  if (!trimmed) return false
  if (path === trimmed) return true
  const normBound = normalizeFieldLeaf(trimmed)
  const normPath = normalizeFieldLeaf(path)
  return normBound !== '' && normBound === normPath
}

/** Sorted top-level JSON keys; `null` = no JSON object; `UNREAD` = lost or repeated-key body (never a refusal twin). */
function requestJsonKeySignature(step: StepBody): string | null | typeof UNREAD {
  const json = stepBodyJson(step)
  if (json === UNREAD) return UNREAD
  if (!json || typeof json !== 'object' || Array.isArray(json)) return null
  return Object.keys(json).sort().join(',')
}

/** Refusal/bound gate (`R4-C-4`, QA-9F2B16C94 n4): double-effect needs peer refusal/bound crossed/`oracleDeclared`; `boundary` binds its probe's object/op/principal. */
export function verifyRepeatedTransitionControl(input: {
  steps: readonly ImpactStep[]
  repeated: RepeatedTransitionCandidate
  boundary: false | ImpactStep
  oracleDeclared: boolean
  invariantBounds?: readonly BusinessInvariantBound[] | null
  allTranscriptSteps: readonly ImpactStep[] | null | undefined
}): RepeatedTransitionControlResult {
  const { steps, repeated, boundary, oracleDeclared, invariantBounds } = input
  const outcome = (
    kind: RepeatedTransitionControlResult['kind'],
    reason: string,
    crossedBoundField: string | null = null,
    refusalControlId: string | null = null,
  ): RepeatedTransitionControlResult => ({
    satisfied: kind !== 'none',
    kind,
    reason,
    refusalControlId,
    crossedBoundField,
  })
  if (!repeated.verified || !repeated.firstStep || !repeated.secondStep) {
    return outcome(
      'none',
      'No verified repeated equal-magnitude transition with pre-first, intermediate, and post-second readbacks.',
    )
  }
  if (repeated.citedWindowIncomplete) {
    return outcome(
      'none',
      `Cited repeated-transition window is incomplete: uncited mutating exchange(s) (${repeated.uncitedMutatingIds.slice(0, 6).join(', ')}) targeted the same resource inside the window.`,
    )
  }
  const pair = [repeated.firstStep, repeated.secondStep]
  if (
    boundary &&
    pair.some(t => sameImpactTarget(boundary, t) && sameImpactPrincipal(boundary, t))
  ) {
    return outcome(
      'boundary',
      'Host-recorded authorization/boundary control corroborated the repeated transition.',
    )
  }

  // (a) Host-recorded single-use or limit refusal control: the first transition's own principal re-sends the same
  // target/operation with matching method & request schema strictly after the first transition (host order, never a
  // concurrent or straddling arm) and gets a TypedOutcome refusal (forbidden/conflict/well-formed validation, or a
  // malformed-request refusal on an identical request body — never anonymous 401, precondition 412, bogus-ID 404, or a
  // 429 throttle). QA-1FCB55C19 n3: a peer's refusal (ownership 403) or a rate limiter never shows a single-use limit.
  const first = repeated.firstStep
  const hostOrder = impactHostOrder({ steps, allTranscriptSteps: input.allTranscriptSteps })
  const firstTenants = actorTenants(first.actor)
  const firstRank = roleRank(first.actor.role)
  const firstKeys = requestJsonKeySignature(first)
  const refusalControl =
    steps.find(control => {
      if (control.arm !== 'control') return false
      if (control === first || control === repeated.secondStep) return false
      if (!control.actor.handle) return false
      if (!stepMutatesState(control)) return false
      if (!sameImpactPrincipal(control, first) || hostOrder(first, control) !== 'before')
        return false
      if ((control.method ?? '').toUpperCase() !== (first.method ?? '').toUpperCase()) return false
      // BH47: the refusal binds the first transition's exact target and decoded operation (never a parent route).
      if (!sameImpactTarget(control, first)) return false
      if (
        isBogusIdSelectivity404(control, first, steps) ||
        isUnprovenEntityControl(control, first, steps)
      )
        return false
      const outcome = foldStatus(control.status)
      if (outcome.kind === 'throttled') return false
      // c60-b7ea1300c1: `Retry-After` marks a passing lock or throttle at any status, as in `conservation.ts` `settlement`.
      if (wireHeaderValues(control.responseHeaders).values.has('retry-after')) return false
      if (
        !outcomeIsRefusalControl(outcome) &&
        !(outcomeIsMalformedRefusal(outcome) && sameRequestBody(control, first))
      )
        return false
      const controlTenants = actorTenants(control.actor)
      if (controlTenants.size > 0 || firstTenants.size > 0) {
        if (
          controlTenants.size === 0 ||
          firstTenants.size === 0 ||
          !actorsShareTenant(control.actor, first.actor)
        ) {
          return false
        }
      }
      const controlRank = roleRank(control.actor.role)
      if (controlRank !== null && firstRank !== null && controlRank < firstRank) return false
      const controlKeys = requestJsonKeySignature(control)
      if (controlKeys === UNREAD || firstKeys === UNREAD) return false
      if (firstKeys !== null && controlKeys !== null && controlKeys !== firstKeys) return false
      return true
    }) ?? null

  if (refusalControl) {
    return outcome(
      'refusal_control',
      `Host-recorded refusal control (${refusalControl.id}, HTTP ${refusalControl.status}) demonstrated a single-use/limit boundary while the repeated transition produced an equal-magnitude double effect.`,
      null,
      refusalControl.id,
    )
  }

  // (b) Explicit host-declared invariant with an explicit bound (single_use / floor / cap) that
  // the second transition actually crosses.
  for (const bound of invariantBounds ?? []) {
    if (!bound || !bound.field || !bound.field.trim()) continue
    if (bound.kind === 'single_use') {
      const hitNumeric = repeated.numericTransitions.find(t =>
        boundMatchesFieldPath(bound.field, t.path),
      )
      if (hitNumeric) {
        return outcome(
          'bound_crossed',
          `Second transition violated host-declared single-use bound on "${hitNumeric.path}" (${hitNumeric.before} -> ${hitNumeric.mid} -> ${hitNumeric.after}).`,
          hitNumeric.path,
        )
      }
      const hitArray = repeated.arrayTransitions.find(
        t =>
          boundMatchesFieldPath(bound.field, t.parentPath) ||
          t.addedPaths.some(p => boundMatchesFieldPath(bound.field, p)),
      )
      if (hitArray) {
        return outcome(
          'bound_crossed',
          `Second transition violated host-declared single-use bound on "${hitArray.parentPath}" (count ${hitArray.beforeCount} -> ${hitArray.midCount} -> ${hitArray.afterCount}).`,
          hitArray.parentPath,
        )
      }
    } else if (
      bound.kind === 'floor' &&
      typeof bound.min === 'number' &&
      Number.isFinite(bound.min)
    ) {
      const hit = repeated.numericTransitions.find(
        t =>
          boundMatchesFieldPath(bound.field, t.path) &&
          t.delta1 < 0 &&
          t.delta2 < 0 &&
          t.mid >= bound.min! &&
          t.after < bound.min!,
      )
      if (hit) {
        return outcome(
          'bound_crossed',
          `Second transition crossed host-declared floor bound (${bound.min}) on "${hit.path}" (${hit.before} -> ${hit.mid} -> ${hit.after}).`,
          hit.path,
        )
      }
    } else if (
      bound.kind === 'cap' &&
      typeof bound.max === 'number' &&
      Number.isFinite(bound.max)
    ) {
      const hitNumeric = repeated.numericTransitions.find(
        t =>
          boundMatchesFieldPath(bound.field, t.path) &&
          t.delta1 > 0 &&
          t.delta2 > 0 &&
          t.mid <= bound.max! &&
          t.after > bound.max!,
      )
      if (hitNumeric) {
        return outcome(
          'bound_crossed',
          `Second transition crossed host-declared cap bound (${bound.max}) on "${hitNumeric.path}" (${hitNumeric.before} -> ${hitNumeric.mid} -> ${hitNumeric.after}).`,
          hitNumeric.path,
        )
      }
      const hitArray = repeated.arrayTransitions.find(
        t =>
          (boundMatchesFieldPath(bound.field, t.parentPath) ||
            t.addedPaths.some(p => boundMatchesFieldPath(bound.field, p))) &&
          t.midCount <= bound.max! &&
          t.afterCount > bound.max!,
      )
      if (hitArray) {
        return outcome(
          'bound_crossed',
          `Second transition crossed host-declared cap bound (${bound.max}) on "${hitArray.parentPath}" (count ${hitArray.beforeCount} -> ${hitArray.midCount} -> ${hitArray.afterCount}).`,
          hitArray.parentPath,
        )
      }
    }
  }

  // (c) Host-declared oracle event.
  if (oracleDeclared) {
    return outcome(
      'oracle_declared',
      'Host-declared invariant oracle event corroborated the verified repeated transition.',
    )
  }

  return outcome(
    'none',
    'Repeated transition moved named field(s), but field names classify only and never prove an invariant violation on their own: require a host-recorded refusal/boundary control or an explicit host-declared bound (single_use/floor/cap) crossed by the second effect.',
  )
}

/** Verify repeated terminal transition (R4-C-4/R3-C-2/R2-C-7/C-6): 2 identical concrete-resource mutations, non-volatile deltas, pre/mid/post readbacks, complete cited window, equal deltas, stale-404; callers must pass through `verifyRepeatedTransitionControl`. */
const CONCRETE_RESOURCE_SLUG_RE = /^[a-z]{2,8}[_-][a-z0-9]{1,}$/i
export const idEnd = (p: string) =>
  isConcreteResourcePath({ route: `/o${p.slice(p.lastIndexOf('/'))}` })

export function isConcreteResourcePath(step: Pick<ImpactStep, 'route' | 'pathAndQuery'>): boolean {
  if (isObjectScopedRequest(step)) return true
  const raw =
    (step.pathAndQuery ?? step.route ?? '')
      .split('?')[0]
      ?.split('#')[0]
      ?.replace(/\/{2,}/g, '/')
      .replace(/\/+$/, '') ?? ''
  const segments = raw.split('/').filter(Boolean)
  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i]!
    if (NON_OBJECT_SEGMENT_RE.test(seg)) continue
    if (CONCRETE_RESOURCE_SLUG_RE.test(seg) && !ROUTE_PREFIX_OR_VERSION_RE.test(segments[i - 1]!)) {
      return true
    }
  }
  return false
}

export function checkSingleStepBoundCrossed(args: {
  beforeFields: ReadonlyMap<string, string>
  afterFields: ReadonlyMap<string, string>
  changedFields: readonly string[]
  invariantBounds?: readonly BusinessInvariantBound[] | null
  baseAttributable: boolean
  oracleDeclared: boolean
}): { crossed: boolean; reason: string } {
  const {
    beforeFields,
    afterFields,
    changedFields,
    invariantBounds,
    baseAttributable,
    oracleDeclared,
  } = args
  if (!baseAttributable && !oracleDeclared) return { crossed: false, reason: '' }
  for (const bound of invariantBounds ?? []) {
    if (!bound || !bound.field || !bound.field.trim()) continue
    for (const path of changedFields) {
      if (!boundMatchesFieldPath(bound.field, path)) continue
      const nBefore = parseFiniteNumber(beforeFields.get(path))
      const nAfter = parseFiniteNumber(afterFields.get(path))
      if (nBefore === null || nAfter === null) continue
      if (bound.kind === 'floor' && typeof bound.min === 'number' && Number.isFinite(bound.min)) {
        if (nBefore >= bound.min && nAfter < bound.min) {
          return {
            crossed: true,
            reason: `Single transition crossed host-declared floor bound (${bound.min}) on "${path}" (${nBefore} -> ${nAfter}).`,
          }
        }
      } else if (
        bound.kind === 'cap' &&
        typeof bound.max === 'number' &&
        Number.isFinite(bound.max)
      ) {
        if (nBefore <= bound.max && nAfter > bound.max) {
          return {
            crossed: true,
            reason: `Single transition crossed host-declared cap bound (${bound.max}) on "${path}" (${nBefore} -> ${nAfter}).`,
          }
        }
      }
    }
  }
  return { crossed: false, reason: '' }
}

// --- Injection family (SQL/NoSQL/template/command/XXE/traversal) ---

export type InjectionFamily =
  | 'sqli'
  | 'nosqli'
  | 'ssti'
  | 'cmdi'
  | 'xxe'
  | 'traversal'
  | 'injection'
