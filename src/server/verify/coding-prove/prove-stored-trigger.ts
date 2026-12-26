/**
 * The trigger read of a two-step stored `query_differential` round (`layer: verify`): the read the script sent right after
 * its settled true and false stores, and how it names what it reads (`StoredTriggerBinding`). When every store allocates
 * a new object (`POST /reports` -> `101`, `GET /reports/101/run`), the two recorded triggers differ in one URL leaf, and
 * the binding names where that id sits in the store answers. The host re-aims the read at each replayed store's object;
 * the untouched kernel re-derives every id from the sealed store answers itself.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  createdIdOf,
  locationPathOf,
  type CreatedIdReading,
  type CreatedIdSource,
  type StoredTriggerBinding,
} from '../../kernel/causal/effects/stored-trigger-binding.ts'
import { decodeComponentOrNull } from '../../kernel/wire-leaves.ts'
import { assertNever } from '../../run-status.ts'
import { actorRequestKeyOf } from './prove-query-diff-arms.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { remapCreatedIdUrl } from './prove-stored-created-id-remap.ts'

/** The recorded trigger read the host re-sends, the store it followed, and its binding. */
export interface RecordedTrigger {
  readonly read: RecordedProveExchange
  readonly store: RecordedProveExchange
  readonly binding: StoredTriggerBinding
}

const readingOf = (store: RecordedProveExchange): CreatedIdReading => {
  const named = custodiedCreatedLocation(store)
  return {
    text: store.responseBody,
    locationPath: named === null ? null : locationPathOf(named.target),
  }
}

/** The request target's leaves under the kernel's names (`path:<i>`, `query:<key>`); `null`: no single reading. */
function targetLeaves(e: RecordedProveExchange): ReadonlyMap<string, string> | null {
  const url = new URL(e.pathAndQuery, 'http://trigger.invalid')
  const path = url.pathname.slice(1).split('/').map(decodeComponentOrNull)
  const query = [...url.searchParams]
  const leaves = new Map<string, string>()
  for (const [i, v] of path.entries()) {
    if (v === null) return null
    leaves.set(`path:${i}`, v)
  }
  for (const [k, v] of query) leaves.set(`query:${k}`, v)
  return leaves.size === path.length + query.length ? leaves : null
}

/** Every place a store answer could name an id: its JSON string / number leaves in document order, then its `Location`. */
function sourcesOf(store: CreatedIdReading): CreatedIdSource[] {
  const out: CreatedIdSource[] = []
  const doc = parseWireJsonText(store.text)
  const open: [path: string, node: unknown][] = doc.kind === 'unique' ? [['', doc.value]] : []
  for (let top = open.pop(); top !== undefined; top = open.pop()) {
    const [path, node] = top
    if (typeof node === 'string' || typeof node === 'number')
      out.push({ kind: 'json_pointer', path })
    else if (node !== null && typeof node === 'object')
      for (const [k, v] of Object.entries(node).reverse())
        open.push([`${path}/${k.replaceAll('~', '~0').replaceAll('/', '~1')}`, v])
  }
  const segments = store.locationPath ?? []
  return [...out, ...segments.map((_, index) => ({ kind: 'location_segment', index }) as const)]
}

/** The binding under which each trigger reads the object its own store created: one differing leaf, one shared source. */
function createdObjectBinding(
  [storeA, readA]: readonly [RecordedProveExchange, RecordedProveExchange],
  [storeB, readB]: readonly [RecordedProveExchange, RecordedProveExchange],
): StoredTriggerBinding | null {
  const [a, b] = [targetLeaves(readA), targetLeaves(readB)]
  if (a === null || b === null || a.size !== b.size || readA.origin !== readB.origin) return null
  const differing = [...a].filter(([k, v]) => b.get(k) !== v)
  const [slot, idA] = differing[0] ?? []
  if (slot === undefined || idA === undefined || differing.length !== 1) return null
  const [ra, rb] = [readingOf(storeA), readingOf(storeB)]
  const source = sourcesOf(ra).find(
    s => createdIdOf(s, ra) === idA && createdIdOf(s, rb) === b.get(slot),
  )
  return source === undefined ? null : { kind: 'created_object', source, slot }
}

/**
 * The model's recorded trigger read of a two-step stored round, or `null`: the exchanges recorded right after the
 * settled true and false stores carry no host-minted handle, differ from the store request, and are one request of
 * one actor (`actorRequestKeyOf`), or that request but for the id their own store created. The kernel judges every rule itself.
 */
export function recordedTrigger(
  state: RoundState,
  trueEx: RecordedProveExchange,
  falseEx: RecordedProveExchange,
): RecordedTrigger | null {
  const next = (e: RecordedProveExchange) =>
    state.exchanges.filter(x => x.seq > e.seq).sort((a, b) => a.seq - b.seq)[0]
  const [afterTrue, afterFalse] = [next(trueEx), next(falseEx)]
  if (afterTrue === undefined || afterFalse === undefined) return null
  const handleFree = afterTrue.usedHandles.length === 0 && afterFalse.usedHandles.length === 0
  const readKey = actorRequestKeyOf(afterTrue)
  if (!handleFree || readKey === actorRequestKeyOf(trueEx)) return null
  // Only the target may differ between the two reads: another actor, origin, method or body is no repeat.
  if (readKey !== actorRequestKeyOf({ ...afterFalse, pathAndQuery: afterTrue.pathAndQuery }))
    return null
  const binding: StoredTriggerBinding | null =
    readKey === actorRequestKeyOf(afterFalse)
      ? { kind: 'fixed' }
      : createdObjectBinding([trueEx, afterTrue], [falseEx, afterFalse])
  return binding === null ? null : { read: afterFalse, store: falseEx, binding }
}

/**
 * The trigger read to send right after `store`. A store answer naming no id leaves the recorded read as it was: the
 * kernel then names the defect off the sealed answer.
 */
export function triggerAfter(
  trigger: RecordedTrigger,
  store: RecordedProveExchange,
): RecordedProveExchange {
  const { read, binding } = trigger
  switch (binding.kind) {
    case 'fixed':
      return read
    case 'created_object': {
      const from = createdIdOf(binding.source, readingOf(trigger.store))
      const to = createdIdOf(binding.source, readingOf(store))
      if (from === null || to === null) return read
      return { ...read, rawRequestUrl: remapCreatedIdUrl(read.rawRequestUrl, [[from, to]]) }
    }
    default:
      return assertNever(binding, 'StoredTriggerBinding')
  }
}
