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
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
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
 * What a complete read shows. `data`: the scalars of a JSON body, and for every array it holds, an empty one included,
 * the start its items' path keys share. `page`: the leaves of a markup page or an export, each under one scanner path.
 */
type StateView =
  | {
      readonly kind: 'data'
      readonly leaves: readonly ScalarLeaf[]
      readonly arrays: ReadonlySet<string>
    }
  | { readonly kind: 'page'; readonly leaves: readonly ScalarLeaf[] }

/**
 * The view a complete read shows, or `null` when its body is cut, absent, undecodable or past the leaf ceiling. A
 * complete JSON body holding no scalar (`[]`, `{"items":[]}`) is a readable empty state: no leaves, not `null`.
 */
function stateViewOf(f: KisFact): StateView | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  if (f.responseJson !== undefined) {
    const leaves = scalarsWithinCeiling(f.responseJson)
    // The key of `["members","0"]` starts with `["members",`, and with `[` when the root is the array.
    const startOf = (path: ScalarLeaf[0]): string =>
      path.length === 0 ? '[' : `${pathKey(path).slice(0, -1)},`
    return leaves === null
      ? null
      : { kind: 'data', leaves, arrays: new Set(arrayPathsOf(f.responseJson).map(startOf)) }
  }
  const shown = responseLeavesOf(f)
  const isLeafy = shown.kind === 'json' || shown.kind === 'markup'
  if (!isLeafy && emptyJsonRootOf(f) === null) return null
  const leaves = isLeafy ? [...shown.leaves].map(([path, v]): ScalarLeaf => [[path], v]) : []
  if (shown.kind === 'markup') return { kind: 'page', leaves }
  const parsed = parseJsonSafe(f.responseBody)
  // `jsonPathLeaves` spells the same item as one step, `.members#0`.
  const json = parsed.ok
    ? arrayPathsOf(parsed.value, (at, key, isItem) => [`${at.join('')}${isItem ? '#' : '.'}${key}`])
    : []
  return {
    kind: 'data',
    leaves,
    arrays: new Set(json.map(([at = '']) => pathKey([`${at}#`]).slice(0, -2))),
  }
}

type SpellStep = (at: ScalarLeaf[0], key: string, isItem: boolean) => ScalarLeaf[0]

/** The path of every array of a JSON value whose depth the leaf projection accepted. */
function arrayPathsOf(
  node: unknown,
  step: SpellStep = (at, key) => [...at, key],
  at: ScalarLeaf[0] = [],
): readonly ScalarLeaf[0][] {
  if (node === null || typeof node !== 'object') return []
  const isArray = Array.isArray(node)
  const below = Object.entries(node).flatMap(([key, v]) =>
    arrayPathsOf(v, step, step(at, key, isArray)),
  )
  return isArray ? [at, ...below] : below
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
function leafPlaceOf(
  kind: StateView['kind'],
  [path]: ScalarLeaf,
): 'page_text' | 'page_shell' | 'data' {
  const [root] = path
  if (kind === 'data' || root === undefined || !root.startsWith('/')) return 'data'
  return root.includes('/~text[') && !root.includes('/title[') ? 'page_text' : 'page_shell'
}

/**
 * What a view after the probe is, beside the views before it:
 *   - `emptied`: it holds no leaf at all;
 *   - `reduced`: it keeps some leaf beyond the shell all pages of an app share, and shows nothing the earlier views lack
 *     (but a clock, or a leaf that is no page text and drifted before): a deletion that only took away;
 *   - `refilled`: it keeps such a leaf and shows something new, but the collection the gone leaves sat in is still there
 *     to be empty (`keepsArrays`, `keepsHeading`): the app says so in the rows' place;
 *   - `another_page`: anything else. An error or sign-in page served with a `200` lacks every row too, and deleted none.
 */
type LaterView = 'emptied' | 'reduced' | 'refilled' | 'another_page'

function laterViewOf(
  was: readonly StateView[],
  stable: readonly ScalarLeaf[],
  view: StateView,
): LaterView {
  if (view.leaves.length === 0) return 'emptied'
  const before = shownOf(was.map(v => v.leaves))
  const [now = new Map<string, string>()] = shownOf([view.leaves])
  const placeOf = (leaf: ScalarLeaf) => leafPlaceOf(view.kind, leaf)
  if (
    was.some(v => v.kind !== view.kind) ||
    !stable.some(
      leaf => placeOf(leaf) !== 'page_shell' && now.get(pathKey(leaf[0])) === textOf(leaf[1]),
    )
  )
    return 'another_page'
  const known = new Set(before.flatMap(v => [...v.values()]))
  const isDrifting = (leaf: ScalarLeaf): boolean => {
    const values = before.map(v => v.get(pathKey(leaf[0])))
    return placeOf(leaf) !== 'page_text' && !values.includes(undefined) && new Set(values).size > 1
  }
  const fresh = view.leaves.filter(
    leaf => !known.has(textOf(leaf[1])) && clockOf(textOf(leaf[1])) === null && !isDrifting(leaf),
  )
  if (fresh.length === 0) return 'reduced'
  const isText = (leaf: ScalarLeaf): boolean => placeOf(leaf) === 'page_text'
  const isRefilled =
    view.kind === 'data'
      ? keepsArrays(was, stable, view)
      : keepsHeading(stable.filter(isText), view.leaves.filter(isText), fresh.filter(isText))
  return isRefilled ? 'refilled' : 'another_page'
}

/** Every leaf gone from `view` sat in an array (the outermost one around it) that `view` still holds. */
function keepsArrays(
  was: readonly StateView[],
  stable: readonly ScalarLeaf[],
  view: StateView & { kind: 'data' },
): boolean {
  const now = new Set(view.leaves.map(([path]) => pathKey(path)))
  const gone = stable.filter(([path]) => !now.has(pathKey(path)))
  const held = was
    .flatMap(v => (v.kind === 'data' ? [...v.arrays] : []))
    .sort((a, b) => a.length - b.length)
  return (
    gone.length > 0 &&
    gone.every(([path]) => {
      // Of the arrays around it, the outermost has the shortest start.
      const [around] = held.filter(start => pathKey(path).startsWith(start))
      return around !== undefined && view.arrays.has(around)
    })
  )
}

/** One step of a scanner path: `li[3]` is the element `li`, the fourth child of its parent. */
const stepOf = (step: string): { readonly name: string; readonly index: number } => {
  const cut = step.lastIndexOf('[')
  return { name: step.slice(0, cut), index: Number(step.slice(cut + 1, -1)) }
}
// @syntactic-regex: wire-grammar WHATWG HTML heading elements (h1 to h6)
const HEADING_ELEMENT = /^h[1-6]$/

/**
 * The heading over the gone text still stands. All that is gone or `fresh` sits in one element; the nearest element
 * around it that had headings of its own must keep them all, one of them ahead of the change. An error page inside the
 * app's layout loses that heading and keeps only the layout's text, so the kept heading must not be the layout's own:
 * it stands right before the change, or its element is only a part of the page, with kept text outside it.
 */
function keepsHeading(
  stable: readonly ScalarLeaf[],
  shown: readonly ScalarLeaf[],
  fresh: readonly ScalarLeaf[],
): boolean {
  const stepsOf = ([[path = '']]: ScalarLeaf): readonly string[] => path.split('/')
  // By value: a row or an element that went away moves the paths of the text after it.
  const values = new Set(shown.map(leaf => textOf(leaf[1])))
  const isKept = (leaf: ScalarLeaf): boolean => values.has(textOf(leaf[1]))
  const gone = stable.filter(leaf => !isKept(leaf))
  const [first, ...rest] = [...gone, ...fresh].map(stepsOf)
  if (gone.length === 0 || first === undefined) return false
  const isWithin = (steps: readonly string[], depth: number): boolean =>
    steps.length > depth && first.slice(0, depth).every((step, i) => steps[i] === step)
  for (let depth = first.length - 1; depth > 0; depth--) {
    if (!rest.every(steps => isWithin(steps, depth))) continue
    const indexOf = (steps: readonly string[]): number => stepOf(steps[depth] ?? '').index
    const headings = stable.filter(leaf => {
      const steps = stepsOf(leaf)
      return isWithin(steps, depth) && HEADING_ELEMENT.test(stepOf(steps[depth] ?? '').name)
    })
    if (headings.length === 0) continue
    if (!headings.every(isKept)) return false
    const change = Math.min(...[first, ...rest].map(indexOf))
    const ahead = headings.map(leaf => indexOf(stepsOf(leaf))).filter(index => index < change)
    const isPart = stable.some(leaf => isKept(leaf) && !isWithin(stepsOf(leaf), depth))
    return ahead.includes(change - 1) || (ahead.length > 0 && isPart)
  }
  return false
}

/** The view is the page the earlier reads showed, so a leaf it lacks is gone. */
function attestsAbsence(view: LaterView): boolean {
  switch (view) {
    case 'emptied':
    case 'reduced':
    case 'refilled':
      return true
    case 'another_page':
      return false
    default:
      return assertNever(view, 'LaterView')
  }
}

/**
 * The leaves every one of `still` shows with one value and none of `moved` shows at all (never a clock): a deleted row.
 * Each later view must still be that page (`laterViewOf`).
 */
function vanishedLeavesOf(still: readonly StateView[], moved: readonly StateView[]): string[] {
  const [was, now] = [shownOf(still.map(v => v.leaves)), shownOf(moved.map(v => v.leaves))]
  const stable = (still[0]?.leaves ?? []).filter(([path, value]) =>
    was.every(view => view.get(pathKey(path)) === textOf(value)),
  )
  if (moved.length === 0 || !moved.every(v => attestsAbsence(laterViewOf(still, stable, v))))
    return []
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
    const was = stateViewOf(before)
    if (was === null) continue
    const isActedObject = readsActedObject(before, probe)
    const deltaOf = (): string[] => {
      if (outcomeIsNotFound(foldStatus(after.status)))
        return isAlone && isActedObject ? was.leaves.map(([path]) => path.join('.')) : []
      const now = outcomeIsOk(foldStatus(after.status)) ? stateViewOf(after) : null
      if (now === null) return []
      const written = writtenLeavesOf(was.leaves, now.leaves, credited)
      if (written.length > 0 || !isAlone || !isActedObject) return written
      // Every read no write separates from the one nearest the probe shows the same state, or the leaf drifts.
      const quietWith = (near: KisFact, all: readonly KisFact[]): readonly KisFact[] =>
        all.filter(f => f !== near && !writes.some(w => mayFallBetween(w, f, near)))
      const earlier = quietWith(before, befores)
      if (!earlier.some(f => precedes(f, before))) return []
      const later = quietWith(after, afters)
      // A view that was not served, or cannot be read, shows no leaf: it attests neither a value nor an absence.
      const viewsOf = (fs: readonly KisFact[]): readonly StateView[] | null => {
        const views = fs.map(f => (outcomeIsOk(foldStatus(f.status)) ? stateViewOf(f) : null))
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
      const changed = movedLeavesOf(
        still.map(v => v.leaves),
        moved.map(v => v.leaves),
      )
      return [...changed, ...(isWhole ? vanishedLeavesOf(still, moved) : [])]
    }
    const [first, ...rest] = deltaOf()
    if (first !== undefined) return [first, ...rest]
  }
  return null
}
