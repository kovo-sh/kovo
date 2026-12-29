/**
 * The state change a write probe left on the recorded wire. Pure over the sealed facts: any doubt is `null`.
 *
 * `state_delta` from HTTP needs one principal's read of one target (`readTargetOf`) before AND after the probe, all three
 * on one state universe (`comparableReadWith`), no other write that may have caused the change between them (one that ran
 * on another lab fork cannot have: `ranOnForeignFork`; one that surely ended before the probe was sent cannot have
 * written a host mint only the probe sent: `probeOnlyMintsOf`, the first case below alone; the probe's own anonymous
 * control sent to the login page did not land: `isBouncedControl`), and one of:
 *   - a changed leaf holding a value the probe itself sent (a clock or a counter that moved on its own is no delta);
 *   - the very object the probe acted on (`readsActedObject`) turning from served to `404` / `410`;
 *   - a leaf of that object that stood still over two reads before the probe, with no write between them, and shows
 *     another value after it (`movedLeavesOf`) or is gone from every `200` page read after it (`vanishedLeavesOf`): one
 *     read before attests nothing about a leaf that drifts on its own.
 *
 * Under an access-control claim the principal must not be the prober reading what may be its own row
 * (`showsCounterpartyState`): such a round only shows that the write landed (`landedOnReadback`).
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'
import {
  foldStatus,
  isPlainOkStatus,
  outcomeIsNotFound,
  outcomeIsOk,
} from '../../protocol/wire-outcome.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { clockOf } from './counterparty-witness.ts'
import { comparableReadWith, ranOnForeignFork } from './fork-universe-scope.ts'
import { isPlainServedWrite, probeOnlyMintsOf, showsMint } from './probe-only-mints.ts'
import { surelyBefore } from './state-pollution.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  claimReferencedIds,
  decodedRequestOf,
  emptyJsonRootOf,
  graphqlDocumentsOf,
  isAnonymousKisFact,
  isAnonymousLoginBounce,
  isLoginBounce,
  isSameOperation,
  leafCarries,
  mintsOf,
  objectArgsOf,
  probeReachOf,
  requestTextOf,
  responseLeavesOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/**
 * What one read asked, as a key: two reads share it only when they show the same view of the same state to one
 * principal (path and query; on a multiplexed endpoint the operation, its arguments and its document, never a request
 * id). `null`: the request cannot be decoded in full.
 */
function readTargetOf(f: KisFact): string | null {
  const decoded = decodedRequestOf(f)
  const base = [f.actorPersona, f.method, f.path]
  if (decoded.transport === 'rest') return JSON.stringify([...base, f.queryPairs ?? f.query ?? {}])
  const args = objectArgsOf(f, decoded)
  const documents = decoded.transport === 'graphql' ? graphqlDocumentsOf(f) : []
  if (args === null || documents === null) return null
  return stableCanonicalJson([...base, decoded.opId, args, documents])
}

/** The concrete ids a path names, each with its position. */
const pathIdsOf = (f: KisFact): readonly string[] => {
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  return f.path.split('/').flatMap((seg, i) => (folded[i] === ':id' ? [`${i}:${seg}`] : []))
}

/**
 * The arguments a multiplexed call passed, sorted, scalars as text (`id: 7` is `id: "7"`). GraphQL decodes them under
 * their root field (`deleteitem.id`), beside the bare variables: only the former are arguments, compared without the
 * field. `[]`: none, or a call that cannot be decoded in full.
 */
function callArgsOf(f: KisFact, decoded: DecodedRequest): readonly (readonly [string, string])[] {
  const entries = Object.entries(objectArgsOf(f, decoded) ?? {})
  const passed =
    decoded.transport === 'graphql'
      ? entries.flatMap(([key, value]) => {
          const cut = key.indexOf('.')
          return cut < 0 ? [] : [[key.slice(cut + 1), value] as const]
        })
      : entries
  return passed
    .map(([key, value]) => {
      const isScalar = value === null || typeof value !== 'object'
      return [key, isScalar ? String(value) : (stableCanonicalJson(value) ?? '')] as const
    })
    .sort(([a, x], [b, y]) => (a === b ? (x < y ? -1 : 1) : a < b ? -1 : 1))
}

/**
 * `read` shows the very object the write `probe` acted on: the same REST path, or the parent resource an action route
 * hangs under (`/orders/7` of `/orders/7/approve`) naming the same path ids; on a multiplexed endpoint, equal non-empty
 * arguments. One shared scalar (`page=1`, `orgId=1`) is no identity.
 */
function readsActedObject(read: KisFact, probe: KisFact): boolean {
  if (read.origin !== probe.origin) return false
  const [mine, theirs] = [decodedRequestOf(read), decodedRequestOf(probe)]
  if (mine.transport !== theirs.transport) return false
  if (mine.transport === 'rest') {
    if (read.path === probe.path) return true
    const ids = pathIdsOf(read)
    return (
      ids.length > 0 &&
      probe.path.startsWith(`${read.path}/`) &&
      isDeepStrictEqual(ids, pathIdsOf(probe))
    )
  }
  const [args, probeArgs] = [callArgsOf(read, mine), callArgsOf(probe, theirs)]
  // A tRPC path spells the procedure, so a query and a mutation of one record never share it.
  const isSameEndpoint = mine.transport === 'trpc' || read.path === probe.path
  return isSameEndpoint && args.length > 0 && isDeepStrictEqual(args, probeArgs)
}

/**
 * The typed scalars a complete read shows, or `null` when its body is cut, absent, undecodable or past the leaf
 * ceiling. A complete JSON body holding no scalar (`[]`, `{"items":[]}`) is a readable empty state: `[]`, not `null`.
 */
function stateLeavesOf(f: KisFact): readonly ScalarLeaf[] | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  if (f.responseJson !== undefined) return scalarsWithinCeiling(f.responseJson)
  const leaves = responseLeavesOf(f)
  if (leaves.kind === 'json' || leaves.kind === 'markup')
    return [...leaves.leaves].map(([path, value]): ScalarLeaf => [[path], value])
  return emptyJsonRootOf(f) === null ? null : []
}

/** Every scalar of a JSON value (`null` past the registered depth ceiling: a partial body shows no state). */
function scalarsWithinCeiling(json: unknown): readonly ScalarLeaf[] | null {
  try {
    return scalarLeaves(json)
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

const textOf = (value: ScalarLeaf[1]): string => String(value).trim().toLowerCase()
const pathKey = (path: ScalarLeaf[0]): string => JSON.stringify(path)

/** The leaves of `after` that changed to a value the probe sent. */
function writtenLeavesOf(
  before: readonly ScalarLeaf[],
  after: readonly ScalarLeaf[],
  sent: readonly ScalarLeaf[],
): string[] {
  const was = new Map(before.map(([path, value]) => [pathKey(path), textOf(value)]))
  const seen = new Set(was.values())
  const wrote = ([path, value]: ScalarLeaf): boolean => {
    const text = textOf(value)
    if (text === '' || was.get(pathKey(path)) === text) return false
    return sent.some(
      ([sentPath, sentValue]) =>
        textOf(sentValue) === text &&
        // A number or flag under another name may have moved on its own; a new string the probe sent has not.
        (sentPath.at(-1) === path.at(-1) || (typeof value === 'string' && !seen.has(text))),
    )
  }
  return after.filter(wrote).map(([path]) => path.join('.'))
}

/** Each view's leaves, by path. */
const shownOf = (
  views: readonly (readonly ScalarLeaf[])[],
): readonly ReadonlyMap<string, string>[] =>
  views.map(leaves => new Map(leaves.map(([path, value]) => [pathKey(path), textOf(value)])))

/** The leaves every one of `still` shows with one value and every one of `moved` with another one (never a clock). */
function movedLeavesOf(
  still: readonly (readonly ScalarLeaf[])[],
  moved: readonly (readonly ScalarLeaf[])[],
): string[] {
  const [was, now] = [shownOf(still), shownOf(moved)]
  const [first] = moved
  return (first ?? [])
    .filter(([path, value]) => {
      const key = pathKey(path)
      const old = was[0]?.get(key)
      const text = textOf(value)
      return (
        old !== undefined &&
        old !== text &&
        was.every(view => view.get(key) === old) &&
        now.every(view => view.get(key) === text) &&
        clockOf(old) === null &&
        clockOf(text) === null
      )
    })
    .map(([path]) => path.join('.'))
}

/** Where a leaf sits: text a markup page shows, the shell around it (doctype, attributes, scripts, title), or data. */
function leafPlaceOf([path]: ScalarLeaf): 'page_text' | 'page_shell' | 'data' {
  const [root] = path
  if (path.length !== 1 || typeof root !== 'string' || !root.startsWith('/')) return 'data'
  return root.includes('/~text[') && !root.includes('/title[') ? 'page_text' : 'page_shell'
}

/**
 * The leaves every one of `still` shows with one value and none of `moved` shows at all (never a clock): a deleted row.
 * Each later view must still be that page: an error or sign-in page served with a `200` lacks every leaf too, and deleted
 * nothing. A deletion only takes away, so that page is empty, or keeps some leaf beyond the shell all pages of an app
 * share and shows no value the earlier views lack (but a clock, or a leaf that is no page text and drifted before).
 */
function vanishedLeavesOf(
  still: readonly (readonly ScalarLeaf[])[],
  moved: readonly (readonly ScalarLeaf[])[],
): string[] {
  const [was, now] = [shownOf(still), shownOf(moved)]
  const [first] = still
  const stable = (first ?? []).filter(([path, value]) =>
    was.every(view => view.get(pathKey(path)) === textOf(value)),
  )
  const kept = new Map(
    stable
      .filter(leaf => leafPlaceOf(leaf) !== 'page_shell')
      .map(([path, value]) => [pathKey(path), textOf(value)]),
  )
  const known = new Set(was.flatMap(view => [...view.values()]))
  const isDrifting = (leaf: ScalarLeaf): boolean => {
    const values = was.map(view => view.get(pathKey(leaf[0])))
    return (
      leafPlaceOf(leaf) !== 'page_text' && !values.includes(undefined) && new Set(values).size > 1
    )
  }
  const isSamePage = (view: readonly ScalarLeaf[]): boolean =>
    view.length === 0 ||
    (view.some(([path, value]) => kept.get(pathKey(path)) === textOf(value)) &&
      view.every(
        leaf => known.has(textOf(leaf[1])) || clockOf(textOf(leaf[1])) !== null || isDrifting(leaf),
      ))
  if (moved.length === 0 || !moved.every(isSamePage)) return []
  return stable
    .filter(
      ([path, value]) =>
        clockOf(textOf(value)) === null && now.every(view => !view.has(pathKey(path))),
    )
    .map(([path]) => path.join('.'))
}

type ReadbackDelta = readonly [string, ...string[]]

/**
 * The HTTP readback delta that bears on the claim, or `null`. An access-control claim says the probe reached another
 * principal's state: a route that ignores the id it was sent and writes the caller's own row changes the caller's own
 * view just the same, so there the prober's own readback shows no such delta (`showsCounterpartyState`).
 */
export function readbackDeltaOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): ReadbackDelta | null {
  const scope = factScopeOf(kisOracleIdentityOf(snapshot))
  switch (scope) {
    case 'access_control':
      return firstDeltaOf(snapshot, probe, before =>
        showsCounterpartyState(snapshot, before, probe),
      )
    case 'not_access_control':
      return firstDeltaOf(snapshot, probe, () => true)
    default:
      return assertNever(scope, 'FactScope')
  }
}

/** Some principal's readback, the prober's own included, shows that the write landed; not whose state it changed. */
export const landedOnReadback = (snapshot: KernelInputSnapshotV1, probe: KisFact): boolean =>
  firstDeltaOf(snapshot, probe, () => true) !== null

/**
 * The read `before` the probe is of state that is not the prober's alone: another principal's view of it, or the
 * prober's view of the very object it then acted on, already carrying a counterparty's host mint. The path never says
 * so: a route may ignore the id it names.
 */
function showsCounterpartyState(
  snapshot: KernelInputSnapshotV1,
  before: KisFact,
  probe: KisFact,
): boolean {
  if (before.actorPersona !== probe.actorPersona) return true
  if (carriesBrokerCutMark(before.responseHeaders) || !readsActedObject(before, probe)) return false
  const shown = responseLeavesOf(before)
  return (
    (shown.kind === 'json' || shown.kind === 'markup') &&
    carriesCounterpartyMint(snapshot, before, shown.leaves)
  )
}

/** The served `leaves` of `f` carry another principal's host mint that its request never sent. */
export function carriesCounterpartyMint(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  leaves: ReadonlyMap<string, string>,
): boolean {
  const request = requestTextOf(f)
  return [...mintsOf(snapshot, f)].some(
    ([mint, custody]) =>
      custody === 'counterparty' &&
      !request.includes(mint.toLowerCase()) &&
      leafCarries(leaves, mint),
  )
}

/**
 * The probe's operation sent anonymously and turned away to the login page: the server asked who is calling, so it wrote
 * nothing. Another operation may land and then redirect to login (a sign-up), and so may this one when the probe's own
 * answer is that same redirect: both still count as writes.
 */
const isBouncedControl = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean =>
  isAnonymousLoginBounce(snapshot, f) &&
  !isLoginBounce(probe) &&
  isSameOperation(f, probe, snapshot.opId)

/** The first delta among the read targets whose view before the probe `bears` on the question asked. */
function firstDeltaOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  bears: (before: KisFact) => boolean,
): ReadbackDelta | null {
  const sent = scalarsWithinCeiling(decodedRequestOf(probe).args)
  if (sent === null) return null
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  const inRound = (f: KisFact): boolean => !runWide.has(f.exchangeId)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const reach = probeReachOf(snapshot, probe)
  const reads = snapshot.facts.filter(
    f =>
      f.origin === probe.origin &&
      inRound(f) &&
      comparableReadWith(probe, f) &&
      decodedRequestOf(f).isReadOperation &&
      !isAnonymousKisFact(snapshot, f),
  )
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      f.origin === probe.origin &&
      statusMayHaveLanded(f.status) &&
      !decodedRequestOf(f).isReadOperation &&
      !isBouncedControl(snapshot, f, probe) &&
      // Every read kept above shares the probe's universe, so a write foreign to the probe is foreign to them all.
      !ranOnForeignFork(f, [probe]) &&
      // Any other write of the round may have caused the change; a run-wide one only when it names the object.
      (inRound(f) || f.path === probe.path || reach.object(f)),
  )
  const mayFallBetween = (w: KisFact, a: KisFact, b: KisFact): boolean =>
    !(precedes(w, a) && precedes(w, b)) && !(precedes(a, w) && precedes(b, w))
  const latest = (a: KisFact, b: KisFact): KisFact => (precedes(a, b) ? b : a)
  const byTarget = Map.groupBy(reads, readTargetOf)
  for (const [target, same] of byTarget) {
    if (target === null) continue
    // The target must show the probed object: its own path, or a view that names it before or after the write.
    if (!same.some(f => f.path === probe.path || reach.object(f))) continue
    const befores = same.filter(f => precedes(f, probe))
    const afters = same.filter(f => precedes(probe, f))
    const [b0, ...bs] = befores
    const [a0, ...as] = afters
    if (b0 === undefined || a0 === undefined) continue
    const before = bs.reduce(latest, b0)
    const after = as.reduce((a, f) => (precedes(f, a) ? f : a), a0)
    if (!outcomeIsOk(foldStatus(before.status)) || !bears(before)) continue
    const between = writes.filter(w => !precedes(w, before) && !precedes(after, w))
    if (!between.every(w => precedes(w, probe) && isPlainServedWrite(w))) continue
    const isAlone = between.length === 0
    const mints = isAlone
      ? []
      : probeOnlyMintsOf(snapshot, probe).filter(m => !showsMint(before, m))
    // Beside another write, only a value holding such a mint is surely the probe's.
    const credited = isAlone ? sent : sent.filter(([, v]) => mints.some(m => textOf(v).includes(m)))
    const was = stateLeavesOf(before)
    if (was === null) continue
    const isActedObject = readsActedObject(before, probe)
    const deltaOf = (): string[] => {
      if (outcomeIsNotFound(foldStatus(after.status)))
        return isAlone && isActedObject ? was.map(([path]) => path.join('.')) : []
      const now = outcomeIsOk(foldStatus(after.status)) ? stateLeavesOf(after) : null
      if (now === null) return []
      const written = writtenLeavesOf(was, now, credited)
      if (written.length > 0 || !isAlone || !isActedObject) return written
      // Every read no write separates from the one nearest the probe shows the same state, or the leaf drifts.
      const quietWith = (near: KisFact, all: readonly KisFact[]): readonly KisFact[] =>
        all.filter(f => f !== near && !writes.some(w => mayFallBetween(w, f, near)))
      const earlier = quietWith(before, befores)
      if (!earlier.some(f => precedes(f, before))) return []
      const later = quietWith(after, afters)
      // A view that was not served, or cannot be read, shows no leaf: it attests neither a value nor an absence.
      const viewsOf = (fs: readonly KisFact[]): readonly (readonly ScalarLeaf[])[] | null => {
        const views = fs.map(f => (outcomeIsOk(foldStatus(f.status)) ? stateLeavesOf(f) : null))
        return views.every(view => view !== null) ? views : null
      }
      const [stillViews, movedViews] = [viewsOf(earlier), viewsOf(later)]
      if (stillViews === null || movedViews === null) return []
      const [still, moved] = [
        [was, ...stillViews],
        [now, ...movedViews],
      ]
      // Only a whole page (`200`, never a `206` part of one) shows that a leaf is gone.
      const isWhole = [after, ...later].every(f => isPlainOkStatus(f.status))
      return [...movedLeavesOf(still, moved), ...(isWhole ? vanishedLeavesOf(still, moved) : [])]
    }
    const [first, ...rest] = deltaOf()
    if (first !== undefined) return [first, ...rest]
  }
  return null
}
