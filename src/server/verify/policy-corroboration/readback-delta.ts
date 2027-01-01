/**
 * The state change a write probe left on the recorded wire. Pure over the sealed facts: any doubt is `null`.
 *
 * `state_delta` from HTTP needs one principal's read of one target (`readTargetOf`) before AND after the probe, all three
 * on one state universe (`comparableReadWith`), no other write that may have caused the change between them (one that ran
 * on another lab fork cannot have: `ranOnForeignFork`; one that surely ended before the probe was sent, or names nothing
 * the probe or the read does (`cannotReleaseMint`), cannot have written a host mint only the probe sent:
 * `probeOnlyMintsOf`, the first case below alone; the probe's own anonymous control sent to the login page did not land:
 * `isBouncedControl`), and one of:
 *   - a changed leaf holding a value the probe itself sent (`CreditedWriteValue`; a clock or a counter that moved on its
 *     own is no delta);
 *   - the very object the probe acted on (`actedObjectOf`), or a part of it (`showsPartOf`), turning from served to
 *     `404` / `410`: a whole binary body is served state too, though it shows no leaf (`servedStateOf`);
 *   - a leaf of that object, or of another principal's object that an earlier write put into the container the probe acted
 *     on (`isHeldByActedContainer`), that stood still over two reads before the probe, with no write between them, and shows
 *     another value after it (`movedLeavesOf`);
 *   - a change of a counterparty's list that two views before the probe show alike (`quietChangeOf`): entries added to or
 *     gone from the collection whose path the probe passed, or the one entry the probe named by its id gone or changed.
 *
 * A list that only changed its order is no delta under any of them, unless the probe sent that very order and every read
 * before it shows the old one (`newOrderOf`).
 *
 * Under an access-control claim the principal must not be the prober reading what may be its own row
 * (`showsCounterpartyState`): such a round only shows that the write landed (`landedOnReadback`).
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { splitPathTail } from '../../core/url/host-marker-path.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import type { DecodedRequest } from '../../protocol/operation-types.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsNotFound,
  outcomeIsOk,
} from '../../protocol/wire-outcome.ts'
import { wireBodyOf } from '../../protocol/wire-payload.ts'
import type { ScalarLeaf } from '../coding-prove/support/json-leaves.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import {
  attestsPostRead,
  type KisZeroMutationPostPlane,
} from '../replay/kis-zero-mutation-post-codec.ts'
import {
  changedEntryOf,
  collectionChangeOf,
  emptiesList,
  idTextOf,
  isSentOrder,
  runLeavesOf,
  textOf,
  vanishedEntryOf,
} from './collection-delta.ts'
import { clockOf } from './counterparty-witness.ts'
import { isCredentialFree } from './credential-free.ts'
import { comparableReadWith, ranOnForeignFork } from './fork-universe-scope.ts'
import { completeBinaryOf } from './opaque-mint-carrier.ts'
import {
  cannotReleaseMint,
  isPlainServedWrite,
  probeOnlyMintsOf,
  showsMint,
} from './probe-only-mints.ts'
import { pathSegmentsOf } from './referent-names.ts'
import { surelyBefore } from './recorded-window.ts'
import { jsonViewOf, measuredDriftOf, scalarsWithinCeiling } from './settled-view.ts'
import { sentIdTieOf, type ObjectTie } from './wire-prior-run.ts'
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
  pathAndQueryOf,
  principalOf,
  probeReachOf,
  requestTextOf,
  responseLeavesOf,
  statusMayHaveLanded,
} from './wire-facts.ts'

/**
 * A `POST` the host saw change nothing: every database of its fork had one digest right before and right after it. The
 * wire codec still reads it as a write; only this sealed fact makes it a read.
 */
export const isZeroMutationPostRead = (
  { zeroMutationPostReads = [] }: KisZeroMutationPostPlane,
  f: KisFact,
): boolean => zeroMutationPostReads.some(read => attestsPostRead(read, f))

/** `f` changed no state: a read by its protocol, or one the host attested. */
export const isStateRead = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  decodedRequestOf(f).isReadOperation || isZeroMutationPostRead(snapshot, f)

/** What one read asked and who asked it: two reads share the key only when they show one view of one state to one principal. */
function readTargetOf(f: KisFact): string | null {
  const asked = requestKeyOf(f)
  return asked === null ? null : JSON.stringify([f.actorPersona, asked])
}

/**
 * What a request asked, whoever sent it, as a key: path and query, and the whole body of one that is no plain read; on a
 * multiplexed endpoint the operation, its arguments and its document, never a request id. `null`: it cannot be decoded in
 * full.
 */
export function requestKeyOf(f: KisFact): string | null {
  const decoded = decodedRequestOf(f)
  const base = [f.method, f.path]
  if (decoded.transport === 'rest') {
    const asked = [...base, f.queryPairs ?? f.query ?? {}]
    return decoded.isReadOperation ? JSON.stringify(asked) : postTargetOf(f, decoded, asked)
  }
  const args = objectArgsOf(f, decoded)
  const documents = decoded.transport === 'graphql' ? graphqlDocumentsOf(f) : []
  if (args === null || documents === null) return null
  return stableCanonicalJson([...base, decoded.opId, args, documents])
}

/** The key of a REST request with a body: what it `asked` by path and query, with its body. `null`: a body no key can hold whole. */
function postTargetOf(
  f: KisFact,
  decoded: Extract<DecodedRequest, { readonly transport: 'rest' }>,
  asked: readonly unknown[],
): string | null {
  const { bodyRead } = decoded
  switch (bodyRead.kind) {
    case 'none':
      return stableCanonicalJson([...asked, bodyRead.kind])
    case 'fields':
    case 'document': {
      // A repeated key keeps one of its values alone, and a body parsed before it was recorded may have lost one.
      const { kind } = wireBodyOf(f.requestBody)
      if (kind === 'json_duplicate_key' || kind === 'pre_parsed_lossy') return null
      // The arguments keep every numeral by its wire text, and hold a document whole.
      const args = objectArgsOf(f, decoded)
      return args === null ? null : stableCanonicalJson([...asked, bodyRead.kind, args])
    }
    case 'unread':
      return null
    default:
      return assertNever(bodyRead, 'RestBodyRead')
  }
}

/** The concrete ids a path names, each with its position; its query names none. */
export const pathIdsOf = (f: KisFact): readonly string[] => {
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  return pathSegmentsOf(f.path).flatMap((seg, i) => (folded[i] === ':id' ? [`${i}:${seg}`] : []))
}

/** Every id the probe names: in its path, its query or its body. */
export const probedIdsOf = (probe: KisFact): ReadonlySet<string> =>
  new Set([
    ...pathIdsOf(probe).map(id => id.slice(id.indexOf(':') + 1).toLowerCase()),
    ...(sentScalarsOf(probe) ?? []).flatMap(([, value]) => idTextOf(value) || []),
  ])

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
 * arguments. One shared scalar (`page=1`, `orgId=1`) is no identity. A query is left out only of a path that names an id:
 * `/doc?id=7` and `/doc?id=8` may be two objects.
 */
function readsActedObject(read: KisFact, probe: KisFact): boolean {
  if (read.origin !== probe.origin) return false
  const [mine, theirs] = [decodedRequestOf(read), decodedRequestOf(probe)]
  if (mine.transport !== theirs.transport) return false
  if (mine.transport === 'rest') {
    // One path may serve every operation of an attested read, so there it names an object only by an id it carries.
    if (read.path === probe.path && mine.isReadOperation) return true
    const ids = pathIdsOf(read)
    const [shown, acted] = [read, probe].map(f => pathSegmentsOf(f.path).join('/')) as [
      string,
      string,
    ]
    return (
      ids.length > 0 &&
      (acted === shown || acted.startsWith(`${shown}/`)) &&
      isDeepStrictEqual(ids, pathIdsOf(probe))
    )
  }
  const [args, probeArgs] = [callArgsOf(read, mine), callArgsOf(probe, theirs)]
  // A tRPC path spells the procedure, so a query and a mutation of one record never share it.
  const isSameEndpoint = mine.transport === 'trpc' || read.path === probe.path
  return isSameEndpoint && args.length > 0 && isDeepStrictEqual(args, probeArgs)
}

/**
 * `read` shows a part of the very REST object the write `probe` acted on (`/files/42/stream` of `/files/42`), naming the
 * same path ids. A part tells of its object only by vanishing with it: any other change of it may be the part's own.
 */
function showsPartOf(read: KisFact, probe: KisFact): boolean {
  if (read.origin !== probe.origin) return false
  if ([read, probe].some(f => decodedRequestOf(f).transport !== 'rest')) return false
  const ids = pathIdsOf(read)
  const [shown, acted] = [read, probe].map(f => pathSegmentsOf(f.path).join('/'))
  return (
    ids.length > 0 && shown!.startsWith(`${acted!}/`) && isDeepStrictEqual(ids, pathIdsOf(probe))
  )
}

/**
 * How `read` shows the object the write `probe` acted on. `path`: both address it (`readsActedObject`). `sent_id`: its path
 * carries an id the probe sent in its query or body (`POST /items/delete {"ids":[7]}` of `/items/7`). `unnamed`: neither.
 */
type ActedObject = 'path' | 'sent_id' | 'unnamed'

/** `least`: the weakest tie that names a sent id. Only a `stated` one credits an effect by itself (`ObjectTie`). */
export function actedObjectOf(
  snapshot: KernelInputSnapshotV1,
  read: KisFact,
  probe: KisFact,
  least: Exclude<ObjectTie, 'none'>,
): ActedObject {
  if (readsActedObject(read, probe)) return 'path'
  if (read.origin !== probe.origin) return 'unnamed'
  const tie = sentIdTieOf(snapshot, read, probe)
  return tie === 'stated' || tie === least ? 'sent_id' : 'unnamed'
}

/** A REST or multiplexed path as a request passes it. */
const isPathValue = (value: unknown): value is string =>
  typeof value === 'string' && value.length > 1 && value.startsWith('/') && !value.startsWith('//')

const hasRepeatedQueryNames = (f: KisFact): boolean => {
  const query = new URLSearchParams(splitPathTail(pathAndQueryOf(f))[1])
  return new Set(query.keys()).size !== query.size
}

/**
 * The probe sent the path of the collection `read` shows: the one path the read passed in its query or body, or its own
 * address when it passed none. A `POST` address may serve every operation, so alone it names no collection.
 */
function namesReadDestination(read: KisFact, probe: KisFact): boolean {
  const [asked, sent] = [decodedRequestOf(read), decodedRequestOf(probe)]
  if (asked.fidelity.kind !== 'exact' || sent.fidelity.kind !== 'exact') return false
  if (carriesBrokerCutMark(probe.requestHeaders)) return false
  if (hasRepeatedQueryNames(read) || hasRepeatedQueryNames(probe)) return false
  const [selecting, passed] = [objectArgsOf(read, asked), objectArgsOf(probe, sent)].map(args =>
    args === null ? null : scalarsWithinCeiling(args),
  )
  if (!selecting || !passed) return false
  const selectors = new Set(selecting.map(([, value]) => value).filter(isPathValue))
  const isOwnAddress = asked.transport === 'rest' && asked.isReadOperation
  if (selectors.size === 0 && isOwnAddress) selectors.add(pathAndQueryOf(read))
  const [destination, ...others] = selectors
  return (
    isPathValue(destination) &&
    others.length === 0 &&
    passed.some(([, value]) => value === destination)
  )
}

/** The path of the innermost record a REST request addresses (`/carts/9` of `/carts/9/checkout`); `null`: it names none. */
function containerPathOf(f: KisFact): string | null {
  if (decodedRequestOf(f).transport !== 'rest') return null
  const folded = canonicalLeadOperationKey(f.method, f.path).split('/')
  const at = folded.lastIndexOf(':id')
  return at < 0
    ? null
    : pathSegmentsOf(f.path)
        .slice(0, at + 1)
        .join('/')
}

/**
 * `before` is another principal's read of an object that an earlier served write of the round put into the very record the
 * probe acted on (`POST /carts/9/items {"productId":7}`, then `POST /carts/9/checkout`, of `/products/7`). The probe names
 * no such object itself, so only a leaf that stood still before it is credited (`movedLeavesOf`), never a value it sent.
 */
function isHeldByActedContainer(
  snapshot: KernelInputSnapshotV1,
  { before, precedes }: ReadWindow,
  probe: KisFact,
): boolean {
  const container = containerPathOf(probe)
  if (container === null || before.actorPersona === probe.actorPersona) return false
  const inRound = roundReaderOf(snapshot)
  return snapshot.facts.some(
    w =>
      w !== probe &&
      inRound(w) &&
      w.origin === probe.origin &&
      comparableReadWith(probe, w) &&
      !isStateRead(snapshot, w) &&
      outcomeIsOk(foldStatus(w.status)) &&
      precedes(w, probe) &&
      containerPathOf(w) === container &&
      sentIdTieOf(snapshot, before, w) === 'stated',
  )
}

/**
 * The typed scalars a complete read shows, or `null` when its body is cut, absent, undecodable or past the leaf
 * ceiling. A complete JSON body holding no scalar (`[]`, `{"items":[]}`) is a readable empty state: `[]`, not `null`.
 */
export function stateLeavesOf(f: KisFact): readonly ScalarLeaf[] | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  if (f.responseJson !== undefined) return scalarsWithinCeiling(f.responseJson)
  const leaves = responseLeavesOf(f)
  if (leaves.kind === 'json' || leaves.kind === 'markup')
    return [...leaves.leaves].map(([path, value]): ScalarLeaf => [[path], value])
  return emptyJsonRootOf(f) === null ? null : []
}

const pathKey = (path: ScalarLeaf[0]): string => JSON.stringify(path)

/**
 * A value whose appearance is credited to the probe. `host_mint`: only the probe sent it, so a page's text that holds it
 * anywhere (`<p>Signed: kovo-mut-…</p>`) shows the write. `plain_scalar`: anyone may write it, so a leaf must equal it.
 */
type CreditedWriteValue =
  | { readonly kind: 'host_mint'; readonly mint: string }
  | { readonly kind: 'plain_scalar'; readonly path: ScalarLeaf[0]; readonly text: string }

/** The leaves of `after` that changed to a value credited to the probe. */
function writtenLeavesOf(
  before: readonly ScalarLeaf[],
  after: readonly ScalarLeaf[],
  credited: readonly CreditedWriteValue[],
): string[] {
  const was = new Map(before.map(([path, value]) => [pathKey(path), textOf(value)]))
  const seen = new Set(was.values())
  const wrote = ([path, value]: ScalarLeaf): boolean => {
    const text = textOf(value)
    if (text === '' || was.get(pathKey(path)) === text) return false
    return credited.some(sent => {
      switch (sent.kind) {
        case 'host_mint':
          return text.includes(sent.mint)
        case 'plain_scalar':
          return (
            sent.text === text &&
            // A number or flag under another name may have moved on its own; a new string the probe sent has not.
            (sent.path.at(-1) === path.at(-1) || (typeof value === 'string' && !seen.has(text)))
          )
        default:
          return assertNever(sent, 'CreditedWriteValue')
      }
    })
  }
  return after.filter(wrote).map(([path]) => path.join('.'))
}

/** The leaves every one of `still` shows with one value and every one of `moved` with another one (never a clock). */
function movedLeavesOf(
  still: readonly (readonly ScalarLeaf[])[],
  moved: readonly (readonly ScalarLeaf[])[],
): string[] {
  const shown = (views: readonly (readonly ScalarLeaf[])[]): ReadonlyMap<string, string>[] =>
    views.map(leaves => new Map(leaves.map(([path, value]) => [pathKey(path), textOf(value)])))
  const [was, now] = [shown(still), shown(moved)]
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

/**
 * The lists of two reads that differ in the order of their lists alone, as they stand after the probe; else `null`. A list
 * with no order of its own may answer so at any time.
 */
function newOrderOf({ before, after }: ReadWindow): readonly (readonly unknown[])[] | null {
  const [was, now] = [jsonViewOf(before), jsonViewOf(after)]
  if (was === undefined || now === undefined) return null
  const change = collectionChangeOf(was, now)
  return change.kind === 'reordered' ? change.lists : null
}

/** The probe sent the order `lists` now have. */
function sentOrder(probe: KisFact, lists: readonly (readonly unknown[])[]): boolean {
  const args = objectArgsOf(probe, decodedRequestOf(probe))
  return args !== null && scalarsWithinCeiling(args) !== null && isSentOrder(lists, args)
}

type ReadbackDelta = readonly [string, ...string[]]

/** A delta beside the two reads that show it. */
export interface ReadbackChange {
  readonly before: KisFact
  readonly after: KisFact
  readonly changed: ReadbackDelta
}

/** One principal's reads of one target around the probe, and what else may have changed the state between the nearest two. */
export interface ReadWindow {
  /** Every read of the target, one that overlaps the probe included. */
  readonly reads: readonly KisFact[]
  /** Every read of the target that ended before the probe was sent, and every one sent after it ended. */
  readonly befores: readonly KisFact[]
  readonly afters: readonly KisFact[]
  /** The nearest read on each side. */
  readonly before: KisFact
  readonly after: KisFact
  /** The other writes that may have run between those two. */
  readonly between: readonly KisFact[]
  /** Another write may have run between the two reads. */
  readonly mayBeSeparated: (a: KisFact, b: KisFact) => boolean
  /** `a` provably ended before `b` was sent. */
  readonly precedes: (a: KisFact, b: KisFact) => boolean
}

export const isGone = (f: KisFact): boolean => outcomeIsNotFound(foldStatus(f.status))

/** The answer flipped from `was` to `is` across the probe, with nothing else to blame and no read that disagrees. */
export function flipped(
  { befores, afters, before, after, between, mayBeSeparated }: ReadWindow,
  was: (f: KisFact) => boolean,
  is: (f: KisFact) => boolean,
): boolean {
  const all = (reads: readonly KisFact[], near: KisFact, holds: (f: KisFact) => boolean) =>
    holds(near) && reads.every(f => f === near || holds(f) || mayBeSeparated(f, near))
  return between.length === 0 && all(befores, before, was) && all(afters, after, is)
}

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
      return (
        firstDeltaOf(snapshot, probe, before => showsCounterpartyState(snapshot, before, probe))
          ?.changed ?? null
      )
    case 'not_access_control':
      return firstDeltaOf(snapshot, probe, () => true)?.changed ?? null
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
export function showsCounterpartyState(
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

/** Every host mint of another principal that the served `leaves` of `f` carry and its request never sent. */
export function counterpartyMintsOf(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  leaves: ReadonlyMap<string, string>,
): readonly string[] {
  const request = requestTextOf(f)
  return [...mintsOf(snapshot, f)].flatMap(([mint, custody]) =>
    custody === 'counterparty' && !request.includes(mint.toLowerCase()) && leafCarries(leaves, mint)
      ? [mint]
      : [],
  )
}

/** The served `leaves` of `f` carry another principal's host mint that its request never sent. */
export const carriesCounterpartyMint = (
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  leaves: ReadonlyMap<string, string>,
): boolean => counterpartyMintsOf(snapshot, f, leaves).length > 0

/**
 * The probe's operation sent anonymously and turned away to the login page: the server asked who is calling, so it wrote
 * nothing. Another operation may land and then redirect to login (a sign-up), and so may this one when the probe's own
 * answer is that same redirect: both still count as writes.
 */
const isBouncedControl = (snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean =>
  isAnonymousLoginBounce(snapshot, f) &&
  !isLoginBounce(probe) &&
  isSameOperation(f, probe, snapshot.opId)

/** Every scalar the arguments of `f` sent; `null` past the leaf ceiling. */
export const sentScalarsOf = (f: KisFact): readonly ScalarLeaf[] | null =>
  scalarsWithinCeiling(decodedRequestOf(f).args)

/** Whether a fact is of the capsule's own round: a run-wide one no claim cites shares no clock with it. */
function roundReaderOf(snapshot: KernelInputSnapshotV1): (f: KisFact) => boolean {
  const cited = claimReferencedIds(snapshot)
  const runWide = new Set((snapshot.claims.priorRunGrants ?? []).filter(id => !cited.has(id)))
  return f => !runWide.has(f.exchangeId)
}

/** Every read target of a signed-in principal that was read on both sides of the probe, on the probe's own state. */
export function readWindowsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ReadWindow[] {
  const inRound = roundReaderOf(snapshot)
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, inRound(a) && inRound(b))
  const reach = probeReachOf(snapshot, probe)
  const reads = snapshot.facts.filter(
    f =>
      f.origin === probe.origin &&
      inRound(f) &&
      comparableReadWith(probe, f) &&
      isStateRead(snapshot, f) &&
      !isAnonymousKisFact(snapshot, f),
  )
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      f.origin === probe.origin &&
      statusMayHaveLanded(f.status) &&
      !isStateRead(snapshot, f) &&
      !isBouncedControl(snapshot, f, probe) &&
      // Every read kept above shares the probe's universe, so a write foreign to the probe is foreign to them all.
      !ranOnForeignFork(f, [probe]) &&
      // Any other write of the round may have caused the change; a run-wide one only when it names the object.
      (inRound(f) || f.path === probe.path || reach.object(f)),
  )
  const mayBeSeparated = (a: KisFact, b: KisFact): boolean =>
    writes.some(w => !(precedes(w, a) && precedes(w, b)) && !(precedes(a, w) && precedes(b, w)))
  const latest = (a: KisFact, b: KisFact): KisFact => (precedes(a, b) ? b : a)
  return [...Map.groupBy(reads, readTargetOf)].flatMap(([target, same]): ReadWindow[] => {
    if (target === null) return []
    const befores = same.filter(f => precedes(f, probe))
    const afters = same.filter(f => precedes(probe, f))
    const [b0, ...bs] = befores
    const [a0, ...as] = afters
    if (b0 === undefined || a0 === undefined) return []
    const before = bs.reduce(latest, b0)
    const after = as.reduce((a, f) => (precedes(f, a) ? f : a), a0)
    const between = writes.filter(w => !precedes(w, before) && !precedes(after, w))
    return [{ reads: same, befores, afters, before, after, between, mayBeSeparated, precedes }]
  })
}

/** What a read that turned to gone shows of the probe's object: `part`, only a sub-resource of it (`showsPartOf`). */
type GoneObject = ActedObject | 'part'

/** What `before` served, by the names of its leaves; a whole binary body has none. `[]`: nothing that can be read whole. */
export const servedStateOf = (
  before: KisFact,
  was: readonly ScalarLeaf[] | null,
): readonly string[] =>
  was?.map(([path]) => path.join('.')) ?? (completeBinaryOf(before) === null ? [] : ['$binary'])

/**
 * The object the probe acted on is gone. One it only named by an id it sent, or whose part alone was read, must have stood
 * still on both sides: every read no write separates from the nearest agrees.
 */
function isDeleted(acted: GoneObject, window: ReadWindow): boolean {
  switch (acted) {
    case 'path':
      return true
    case 'sent_id':
    case 'part':
      return flipped(window, f => outcomeIsOk(foldStatus(f.status)), isGone)
    case 'unnamed':
      return false
    default:
      return assertNever(acted, 'ActedObject')
  }
}

/**
 * What one reader's quiet reads around the probe show: every one before it agrees, and so does every one after, but for the
 * scalars beside the lists that already drifted between the reads before it (`measuredDriftOf`), which are blanked.
 */
interface QuietViews {
  /** Nothing drifted: the views are whole. */
  readonly isExact: boolean
  readonly was: unknown
  readonly now: unknown
}

/** The probe's own request, sent without any credential strictly before or after it and refused for that: it wrote nothing. */
function isRefusedBareCopy(snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean {
  if (!outcomeIsAuthDenial(foldStatus(f.status)) || !isCredentialFree(snapshot, f)) return false
  const asked = requestKeyOf(probe)
  const isOrdered = surelyBefore(f, probe, false) || surelyBefore(probe, f, false)
  return isOrdered && asked !== null && requestKeyOf(f) === asked
}

/**
 * The JSON views of another principal's reads around the probe. `null` unless two reads before it show one state and no
 * other write, whatever its answer, may have run from the first of them to the last read counted. Only the probe's own
 * refused credential-free copy is no such write (`isRefusedBareCopy`).
 */
export function quietViewsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  window: ReadWindow,
): QuietViews | null {
  const { before, after, befores, afters } = window
  const reader = principalOf(snapshot, before)
  if (
    reader.handle === null ||
    (probe.actorPersona !== null && reader.account.has(probe.actorPersona))
  )
    return null
  // The probe supplies no value the change could hold, so sequence numbers alone cannot establish causation.
  const precedes = (a: KisFact, b: KisFact): boolean => surelyBefore(a, b, false)
  if (!precedes(before, probe) || !precedes(probe, after)) return null

  // A write may have changed state even if its response claims failure. Refuse an unordered write as well.
  const writes = snapshot.facts.filter(
    f =>
      f !== probe &&
      f.origin === probe.origin &&
      !ranOnForeignFork(f, [probe]) &&
      !isStateRead(snapshot, f) &&
      !isRefusedBareCopy(snapshot, f, probe),
  )
  const quiet = (first: KisFact, last: KisFact): boolean =>
    writes.every(w => precedes(w, first) || precedes(last, w))
  if (!quiet(before, after)) return null
  const earlier = befores.filter(f => f !== before && quiet(f, after))
  if (!earlier.some(f => precedes(f, before))) return null
  const [shown, changed] = [jsonViewOf(before), jsonViewOf(after)]
  if (shown === undefined || changed === undefined) return null
  const drift = measuredDriftOf(shown, earlier.map(jsonViewOf))
  if (drift === null) return null
  const [was, now] = [drift.settle(shown), drift.settle(changed)]
  const agrees = (f: KisFact): boolean => isDeepStrictEqual(drift.settle(jsonViewOf(f)), now)
  if (!afters.every(f => f === after || !quiet(before, f) || agrees(f))) return null
  return { was, now, isExact: drift.isNone }
}

/**
 * What changed in the lists another principal's quiet reads show, tied to the probe by the collection's path or by the id of
 * the one entry. A list that lost every entry may be an error served as an empty one, so a removal must leave some. A path
 * names no entry, so it ties a change only where nothing else moved: a drifting number may be the count of a busy list.
 */
function quietChangeOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  window: ReadWindow,
): readonly string[] {
  const views = quietViewsOf(snapshot, probe, window)
  if (views === null) return []
  const { was, now, isExact } = views
  const ids = probedIdsOf(probe)
  const namesList = (): boolean => isExact && namesReadDestination(window.before, probe)
  const change = collectionChangeOf(was, now)
  switch (change.kind) {
    case 'inserted':
      return namesList() ? runLeavesOf(change.runs) : []
    case 'removed': {
      if (emptiesList(change)) return []
      const vanished = vanishedEntryOf(change, ids)
      if (vanished.length > 0) return vanished
      return namesList() ? runLeavesOf(change.runs) : []
    }
    case 'reordered':
      return []
    case 'unexplained':
      // No list gained or lost anything; the entry the probe named may still show another state in its place.
      return changedEntryOf(was, now, ids)
    default:
      return assertNever(change, 'CollectionChange')
  }
}

/** The first delta among the read targets whose view before the probe `bears` on the question asked. */
export function firstDeltaOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  bears: (before: KisFact) => boolean,
): ReadbackChange | null {
  const sent = sentScalarsOf(probe)
  if (sent === null) return null
  const reach = probeReachOf(snapshot, probe)
  for (const window of readWindowsOf(snapshot, probe)) {
    const { befores, afters, before, after, between, mayBeSeparated, precedes } = window
    if (!outcomeIsOk(foldStatus(before.status)) || !bears(before)) continue
    const newOrder = newOrderOf(window)
    if (newOrder !== null && !sentOrder(probe, newOrder)) continue
    // The target must show the probed object: its own path, or a view that names it before or after the write.
    const isNamed = window.reads.some(f => f.path === probe.path || reach.statedObject(f))
    const isHeld = between.length === 0 && isHeldByActedContainer(snapshot, window, probe)
    const listChange = (): ReadbackChange | null => {
      if (between.length !== 0) return null
      const [first, ...rest] = quietChangeOf(snapshot, probe, window)
      return first === undefined ? null : { before, after, changed: [first, ...rest] }
    }
    if (!isNamed && !isHeld) {
      const change = listChange()
      if (change !== null) return change
      continue
    }
    const cannotExplainMint = (w: KisFact): boolean =>
      precedes(w, probe)
        ? isPlainServedWrite(w)
        : precedes(probe, w) && cannotReleaseMint(snapshot, w, probe, after)
    if (!between.every(cannotExplainMint)) continue
    const isAlone = between.length === 0
    // The prober's own page may echo what it just submitted, so only another reader's page is searched for the mint.
    const isPageOfAnother =
      after.actorPersona !== probe.actorPersona && responseLeavesOf(after).kind === 'markup'
    const mints =
      isAlone && !isPageOfAnother
        ? []
        : probeOnlyMintsOf(snapshot, probe).filter(m => !showsMint(before, m))
    // Beside another write, only a value holding such a mint is surely the probe's.
    const scalars = isAlone ? sent : sent.filter(([, v]) => mints.some(m => textOf(v).includes(m)))
    const credited: readonly CreditedWriteValue[] = [
      ...scalars.map(([path, v]) => ({ kind: 'plain_scalar', path, text: textOf(v) }) as const),
      ...(isPageOfAnother ? mints.map(mint => ({ kind: 'host_mint', mint }) as const) : []),
    ]
    const was = stateLeavesOf(before)
    const acted = isAlone ? actedObjectOf(snapshot, before, probe, 'stated') : 'unnamed'
    const deltaOf = (): readonly string[] => {
      if (isGone(after)) {
        const isPart = isAlone && acted === 'unnamed' && showsPartOf(before, probe)
        return isDeleted(isPart ? 'part' : acted, window) ? servedStateOf(before, was) : []
      }
      if (was === null) return []
      const now = outcomeIsOk(foldStatus(after.status)) ? stateLeavesOf(after) : null
      if (now === null) return []
      // A value that only changed its place was there before: a new order is the probe's only over quiet reads, below.
      const written = isNamed && newOrder === null ? writtenLeavesOf(was, now, credited) : []
      if (written.length > 0 || (acted === 'unnamed' && !isHeld)) return written
      // Every read no write separates from the one nearest the probe shows the same state, or the leaf drifts.
      const quietWith = (near: KisFact, all: readonly KisFact[]): readonly KisFact[] =>
        all.filter(f => f !== near && !mayBeSeparated(f, near))
      const earlier = quietWith(before, befores)
      if (!earlier.some(f => precedes(f, before))) return []
      const later = quietWith(after, afters)
      const agree = (near: KisFact, others: readonly KisFact[]): boolean =>
        others.every(f => isDeepStrictEqual(jsonViewOf(f), jsonViewOf(near)))
      if (newOrder !== null && !(agree(before, earlier) && agree(after, later))) return []
      const viewsOf = (fs: readonly KisFact[]) =>
        fs.map(f => (outcomeIsOk(foldStatus(f.status)) ? stateLeavesOf(f) : null) ?? [])
      return movedLeavesOf([was, ...viewsOf(earlier)], [now, ...viewsOf(later)])
    }
    const [first, ...rest] = deltaOf()
    if (first !== undefined) return { before, after, changed: [first, ...rest] }
    const change = listChange()
    if (change !== null) return change
  }
  return null
}
